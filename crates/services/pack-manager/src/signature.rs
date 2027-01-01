//! Pack lane P3 (PQ-Hybrid v1) — post-quantum hybrid signed manifests (`ed25519-mldsa65`).
//!
//! A pack MAY ship a top-level `pack.sig` (a regular file on the `layout.rs`
//! allow-list) carrying an `Ed25519 + ML-DSA-65` (NIST FIPS 204) composite
//! signature over the EXACT bytes of `pack.yaml`:
//!
//! ```yaml
//! alg: ed25519-mldsa65
//! public-key: <3968 hex chars>    # 32B Ed25519 || 1952B ML-DSA-65 verifying key
//! signature: <6746 hex chars>     # 64B Ed25519 || 3309B ML-DSA-65 signature
//! ```
//!
//! Both `Ed25519::verify_strict` AND `ML-DSA-65::verify` must succeed (Hybrid
//! `AND` verification) over the domain-separated SHA-512 digest of `pack.yaml`.
//! Legacy single-curve `alg: ed25519` is intentionally rejected so there is zero
//! post-quantum downgrade surface.

use std::path::Path;

use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroize;

use crate::error::PackError;

/// Top-level file name of the manifest signature.
pub const PACK_SIG_FILENAME: &str = "pack.sig";

/// Canonical post-quantum hybrid signature algorithm identifier.
pub const PACK_SIG_ALG: &str = "ed25519-mldsa65";

/// Root signing seed byte length (`32 B` Ed25519 seed `||` `32 B` ML-DSA-65 `ξ` seed).
pub const PACK_SIGNING_SEED_LEN: usize = 64;

/// Composite public-key byte length (`32 B` Ed25519 `||` `1,952 B` ML-DSA-65).
pub const PACK_COMPOSITE_PUBKEY_LEN: usize = 32 + 1952;

/// Composite signature byte length (`64 B` Ed25519 `||` `3,309 B` ML-DSA-65).
pub const PACK_COMPOSITE_SIG_LEN: usize = 64 + 3309;

const PACK_SIG_DOMAIN: &[u8] = b"advance-pack-sig/ed25519-mldsa65/v1\0";
const PACK_SIG_MLDSA_CTX: &[u8] = b"advance-pack-sig/v1";

/// Bound on `pack.sig` read (`~10.8 KiB` encoded YAML, capped at `16 KiB`).
const MAX_PACK_SIG_BYTES: u64 = 16_384;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackSigFile {
    alg: String,
    #[serde(rename = "public-key")]
    public_key: String,
    signature: String,
}

fn canonical_pack_yaml_digest(pack_yaml_bytes: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(PACK_SIG_DOMAIN);
    hasher.update((pack_yaml_bytes.len() as u64).to_be_bytes());
    hasher.update(pack_yaml_bytes);
    let out = hasher.finalize();
    let mut digest = [0u8; 64];
    digest.copy_from_slice(&out);
    digest
}

/// Compute a compact 64-hex SHA-256 fingerprint of a verified composite public key hex string.
pub fn composite_pubkey_fingerprint_hex(pubkey_hex: &str) -> Option<String> {
    let bytes = decode_hex_vec(pubkey_hex, PACK_COMPOSITE_PUBKEY_LEN, "public-key").ok()?;
    Some(hex::encode(Sha256::digest(&bytes)))
}

fn root_matches_pubkey(root_entry: &str, pubkey_hex_lower: &str, fp_hex_lower: &str) -> bool {
    let trimmed = root_entry.trim();
    if let Some(want_fp) = trimmed.strip_prefix("sha256:") {
        want_fp.eq_ignore_ascii_case(fp_hex_lower)
    } else {
        trimmed.eq_ignore_ascii_case(pubkey_hex_lower)
    }
}

/// Verify `<pack_dir>/pack.sig` (if present) over `pack_yaml_bytes`.
///
/// Returns `Ok(None)` when the file is absent or the (valid) signer is not one
/// of `trust_roots`; `Ok(Some(hex))` with the lower-case hex composite public
/// key when a trust root signed the manifest; `Err(SignatureInvalid)` when the
/// file is present but malformed or either half of its hybrid signature does
/// not verify.
pub fn verify_pack_signature(
    pack_dir: &Path,
    pack_yaml_bytes: &[u8],
    pack_name: &str,
    trust_roots: &[String],
) -> Result<Option<String>, PackError> {
    let path = pack_dir.join(PACK_SIG_FILENAME);
    let invalid = |reason: String| PackError::SignatureInvalid {
        pack: pack_name.to_string(),
        reason,
    };
    let md = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(PackError::Io { path, source: e }),
        Ok(md) => md,
    };
    if md.file_type().is_symlink() {
        return Err(invalid("pack.sig is a symlink (rejected)".into()));
    }
    if !md.is_file() {
        return Err(invalid("pack.sig is not a regular file".into()));
    }
    if md.len() > MAX_PACK_SIG_BYTES {
        return Err(invalid(format!(
            "pack.sig exceeds max size {MAX_PACK_SIG_BYTES} bytes ({} bytes)",
            md.len()
        )));
    }
    let text = std::fs::read_to_string(&path).map_err(|e| PackError::Io {
        path: path.clone(),
        source: e,
    })?;
    let public_key_hex = parse_and_verify(&text, pack_yaml_bytes).map_err(invalid)?;
    let fp_hex = hex::encode(Sha256::digest(
        hex::decode(&public_key_hex).unwrap_or_default(),
    ));
    let known = trust_roots
        .iter()
        .any(|root| root_matches_pubkey(root, &public_key_hex, &fp_hex));
    Ok(known.then_some(public_key_hex))
}

/// Sign `pack_yaml_bytes` deterministically with a 64-byte PQ-Hybrid root seed
/// (`32 B` Ed25519 seed `||` `32 B` ML-DSA-65 `ξ` seed): returns the `pack.sig`
/// YAML document text and the lower-case hex composite public key (`3,968` hex chars).
pub fn sign_pack_yaml(
    pack_yaml_bytes: &[u8],
    secret: &[u8; PACK_SIGNING_SEED_LEN],
) -> (String, String) {
    let mut ed_seed = [0u8; 32];
    ed_seed.copy_from_slice(&secret[..32]);
    let ed_sk = EdSigningKey::from_bytes(&ed_seed);
    ed_seed.zeroize();

    let mut pq_xi = [0u8; 32];
    pq_xi.copy_from_slice(&secret[32..]);
    let (pq_pk, pq_sk) = ml_dsa_65::KG::keygen_from_seed(&pq_xi);
    pq_xi.zeroize();

    let mut pk_bytes = Vec::with_capacity(PACK_COMPOSITE_PUBKEY_LEN);
    pk_bytes.extend_from_slice(ed_sk.verifying_key().as_bytes());
    pk_bytes.extend_from_slice(&pq_pk.into_bytes());
    let public_hex = hex::encode(&pk_bytes);

    let digest = canonical_pack_yaml_digest(pack_yaml_bytes);
    let ed_sig = ed_sk.sign(&digest);
    let pq_sig = pq_sk
        .try_sign_with_seed(&[0u8; 32], &digest, PACK_SIG_MLDSA_CTX)
        .expect("deterministic ML-DSA-65 signing with valid 19-byte context");

    let mut sig_bytes = Vec::with_capacity(PACK_COMPOSITE_SIG_LEN);
    sig_bytes.extend_from_slice(&ed_sig.to_bytes());
    sig_bytes.extend_from_slice(&pq_sig);

    let text = format!(
        "alg: {PACK_SIG_ALG}\npublic-key: {public_hex}\nsignature: {}\n",
        hex::encode(&sig_bytes)
    );
    (text, public_hex)
}

/// Derive the lower-case hex composite public key (`3,968` hex chars) from a
/// 64-byte PQ-Hybrid root seed.
pub fn public_key_hex(secret: &[u8; PACK_SIGNING_SEED_LEN]) -> String {
    let mut ed_seed = [0u8; 32];
    ed_seed.copy_from_slice(&secret[..32]);
    let ed_sk = EdSigningKey::from_bytes(&ed_seed);
    ed_seed.zeroize();

    let mut pq_xi = [0u8; 32];
    pq_xi.copy_from_slice(&secret[32..]);
    let (pq_pk, _pq_sk) = ml_dsa_65::KG::keygen_from_seed(&pq_xi);
    pq_xi.zeroize();

    let mut pk_bytes = Vec::with_capacity(PACK_COMPOSITE_PUBKEY_LEN);
    pk_bytes.extend_from_slice(ed_sk.verifying_key().as_bytes());
    pk_bytes.extend_from_slice(&pq_pk.into_bytes());
    hex::encode(&pk_bytes)
}

/// Verify an arbitrary `pack.sig` YAML document against `message`, returning
/// the canonical lower-case hex composite public key on success.
pub fn verify_pack_sig_document(text: &str, message: &[u8]) -> Result<String, String> {
    parse_and_verify(text, message)
}

fn parse_and_verify(text: &str, message: &[u8]) -> Result<String, String> {
    if crate::manifest::yaml_has_alias_refs(text) {
        return Err("pack.sig contains YAML alias references (rejected)".into());
    }
    let sig: PackSigFile = serde_yml::from_str(text).map_err(|e| format!("pack.sig parse: {e}"))?;
    if sig.alg != PACK_SIG_ALG {
        return Err(format!(
            "unsupported signature algorithm {:?} (only {PACK_SIG_ALG})",
            sig.alg
        ));
    }
    let pk_bytes = decode_hex_vec(&sig.public_key, PACK_COMPOSITE_PUBKEY_LEN, "public-key")?;
    let sig_bytes = decode_hex_vec(&sig.signature, PACK_COMPOSITE_SIG_LEN, "signature")?;

    let digest = canonical_pack_yaml_digest(message);

    // 1. Classical Ed25519 strict verification (rejects small-order / non-canonical points).
    let mut ed_pk_arr = [0u8; 32];
    ed_pk_arr.copy_from_slice(&pk_bytes[..32]);
    let ed_vk = EdVerifyingKey::from_bytes(&ed_pk_arr)
        .map_err(|e| format!("public-key Ed25519 half is invalid: {e}"))?;
    let mut ed_sig_arr = [0u8; 64];
    ed_sig_arr.copy_from_slice(&sig_bytes[..64]);
    let ed_sig = EdSignature::from_bytes(&ed_sig_arr);
    ed_vk.verify_strict(&digest, &ed_sig).map_err(|_| {
        "Ed25519 half of hybrid signature does not verify over pack.yaml".to_string()
    })?;

    // 2. Post-Quantum NIST FIPS 204 ML-DSA-65 verification.
    let mut pq_pk_arr = [0u8; 1952];
    pq_pk_arr.copy_from_slice(&pk_bytes[32..]);
    let pq_vk = ml_dsa_65::PublicKey::try_from_bytes(pq_pk_arr)
        .map_err(|_| "public-key ML-DSA-65 half is invalid".to_string())?;
    let mut pq_sig_arr = [0u8; 3309];
    pq_sig_arr.copy_from_slice(&sig_bytes[64..]);
    if !pq_vk.verify(&digest, &pq_sig_arr, PACK_SIG_MLDSA_CTX) {
        return Err("ML-DSA-65 half of hybrid signature does not verify over pack.yaml".into());
    }

    Ok(hex::encode(pk_bytes))
}

fn decode_hex_vec(s: &str, len: usize, field: &str) -> Result<Vec<u8>, String> {
    if s.len() != len * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{field} must be {} hex chars (got {} chars)",
            len * 2,
            s.len()
        ));
    }
    hex::decode(s).map_err(|e| format!("{field} hex decode: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &[u8] = b"name: foo\nversion: 1.0.0\n";

    fn signed_doc(seed: u8, message: &[u8]) -> (String, String) {
        sign_pack_yaml(message, &[seed; PACK_SIGNING_SEED_LEN])
    }

    #[test]
    fn verifies_pq_hybrid_and_reports_lowercase_key() {
        let (doc, pk) = signed_doc(1, YAML);
        assert_eq!(pk.len(), PACK_COMPOSITE_PUBKEY_LEN * 2);
        let upper = doc
            .replace(&pk, &pk.to_uppercase())
            .replace("alg: ed25519-mldsa65", "alg: ED25519-MLDSA65");
        assert!(parse_and_verify(&upper, YAML).is_err());
        let upper_hex_only = doc.replace(&pk, &pk.to_uppercase());
        assert_eq!(parse_and_verify(&upper_hex_only, YAML).unwrap(), pk);
    }

    #[test]
    fn rejects_manifest_tamper_single_curve_downgrade_and_individual_half_corruption() {
        let (doc, pk) = signed_doc(1, YAML);
        assert!(parse_and_verify(&doc, b"name: bar\n")
            .unwrap_err()
            .contains("does not verify"));
        // Reject legacy single-curve `alg: ed25519` downgrade attempt.
        assert!(
            parse_and_verify(&doc.replace("ed25519-mldsa65", "ed25519"), YAML)
                .unwrap_err()
                .contains("algorithm")
        );
        // Corrupt ONLY the Ed25519 half (first byte of signature) -> rejected!
        let parsed: PackSigFile = serde_yml::from_str(&doc).unwrap();
        let mut sig_raw = hex::decode(&parsed.signature).unwrap();
        sig_raw[0] ^= 0x01;
        let bad_ed = format!(
            "alg: {PACK_SIG_ALG}\npublic-key: {pk}\nsignature: {}\n",
            hex::encode(&sig_raw)
        );
        assert!(parse_and_verify(&bad_ed, YAML)
            .unwrap_err()
            .contains("Ed25519"));

        // Corrupt ONLY the ML-DSA-65 half (last byte of signature) -> rejected!
        sig_raw[0] ^= 0x01;
        *sig_raw.last_mut().unwrap() ^= 0x01;
        let bad_pq = format!(
            "alg: {PACK_SIG_ALG}\npublic-key: {pk}\nsignature: {}\n",
            hex::encode(&sig_raw)
        );
        assert!(parse_and_verify(&bad_pq, YAML)
            .unwrap_err()
            .contains("ML-DSA-65"));

        // Alias bomb rejected.
        assert!(parse_and_verify(
            "alg: &a ed25519-mldsa65\npublic-key: *a\nsignature: *a\n",
            YAML
        )
        .unwrap_err()
        .contains("alias"));
    }

    #[test]
    fn file_level_semantics_absent_unknown_root_fingerprint_and_symlink() {
        let dir = tempfile::TempDir::new().unwrap();
        assert_eq!(
            verify_pack_signature(dir.path(), YAML, "foo", &[]).unwrap(),
            None
        );
        let (doc, pk) = signed_doc(2, YAML);
        std::fs::write(dir.path().join(PACK_SIG_FILENAME), &doc).unwrap();
        assert_eq!(
            verify_pack_signature(dir.path(), YAML, "foo", &[]).unwrap(),
            None
        );
        let (_, other) = signed_doc(3, YAML);
        assert_eq!(
            verify_pack_signature(dir.path(), YAML, "foo", &[other]).unwrap(),
            None
        );
        assert_eq!(
            verify_pack_signature(dir.path(), YAML, "foo", &[pk.to_uppercase()]).unwrap(),
            Some(pk.clone())
        );
        // Also matches `sha256:<fingerprint>` root shorthand.
        let fp = format!("sha256:{}", composite_pubkey_fingerprint_hex(&pk).unwrap());
        assert_eq!(
            verify_pack_signature(dir.path(), YAML, "foo", &[fp]).unwrap(),
            Some(pk.clone())
        );
        assert!(matches!(
            verify_pack_signature(dir.path(), b"tampered", "foo", &[]),
            Err(PackError::SignatureInvalid { .. })
        ));
        #[cfg(unix)]
        {
            let link_dir = tempfile::TempDir::new().unwrap();
            std::os::unix::fs::symlink(
                dir.path().join(PACK_SIG_FILENAME),
                link_dir.path().join(PACK_SIG_FILENAME),
            )
            .unwrap();
            assert!(matches!(
                verify_pack_signature(link_dir.path(), YAML, "foo", &[pk]),
                Err(PackError::SignatureInvalid { .. })
            ));
        }
    }
}
