//! `ComponentRegistry` — SQLite-backed CONTRACT-218 observation identity registry.
//!
//! Path-confinement on `open_in(trusted_root, db_filename)`:
//! 1. Grammar gate on `db_filename`: `^[a-zA-Z0-9._-]+$`, reject leading-dot,
//!    reject `.` / `..` / empty.
//! 2. Canonicalize `trusted_root`; final_path = `canonical_trusted_root.join(db_filename)`;
//!    sanity-check `final_path.starts_with(canonical_trusted_root)`.
//! 3. `symlink_metadata(&final_path)` — if the path EXISTS and is a symlink,
//!    reject. Catches the static "attacker pre-planted symlink leaf" case.
//!
//! All rusqlite calls run inside `tokio::task::spawn_blocking` because the
//! rusqlite API is synchronous; this avoids blocking the Tokio runtime.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Mutex;

use crate::observation_anchor::{RegistryAnchorTuple, VerifiedEmptyRegistryGenesis};

/// Minimum recurring interval floor retained for pre-C218 legacy row validation.
pub const MIN_RECURRING_INTERVAL_MS: i64 = 100;

/// Maximum submitter-id length retained for pre-C218 legacy row validation.
pub const MAX_SUBMITTER_LEN: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
struct CanonicalSchemaObject {
    object_type: String,
    name: String,
    table_name: String,
    sql: Option<String>,
}

const OBSERVATION_SCHEMA_V1_FINGERPRINT_DOMAIN: &[u8] =
    b"advance.contract218.sqlite-master-schema.v1\0";
// Ratified CONTRACT-218 v1 33-object schema KAT (`Along <= 0.1.86` / `OSS <= v0.1.91`).
const OBSERVATION_SCHEMA_V1_FINGERPRINT: [u8; 32] = [
    0x73, 0x14, 0x5f, 0xc0, 0xd5, 0x0d, 0xbd, 0x1b, 0x2b, 0x73, 0x75, 0x62, 0x95, 0xce, 0x85, 0x78,
    0xe5, 0xa5, 0x28, 0x40, 0x33, 0x59, 0xe6, 0x1a, 0x5b, 0x5d, 0xca, 0xf9, 0x19, 0x0a, 0x73, 0xd0,
];

const OBSERVATION_SCHEMA_FINGERPRINT_DOMAIN: &[u8] =
    b"advance.contract218.sqlite-master-schema.v2\0";
// Independent KAT over the canonical v2 encoding documented in MODULE-014 / CONTRACT-261.
const OBSERVATION_SCHEMA_FINGERPRINT: [u8; 32] = [
    0x88, 0x6b, 0x30, 0x75, 0x0a, 0x41, 0xd1, 0x9a, 0x52, 0x09, 0xca, 0x7d, 0x61, 0x31, 0xfd, 0x06,
    0x06, 0x2a, 0x6c, 0x0b, 0x89, 0x40, 0xd9, 0x97, 0xbd, 0x5d, 0x4a, 0x74, 0xcc, 0xc4, 0xb8, 0xbe,
];

/// SQLite-backed CONTRACT-218 observation identity registry.
pub struct ComponentRegistry {
    pub(crate) conn: Arc<Mutex<Connection>>,
    db_path: PathBuf,
    /// One lock orders every CONTRACT-218 provider mutation over this exact
    /// connection.  The external anchor transition is driven while this lock
    /// is held; there is no second provider-side write lane.
    pub(crate) observation_mutation_lock: Arc<Mutex<()>>,
    observation_provider_claimed: Arc<AtomicBool>,
}

/// Registry-layer errors.
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("io error: {0}")]
    Io(String),
    #[error("sql error: {0}")]
    Sql(String),
    #[error("serde error: {0}")]
    Serde(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("path confinement violation: {0}")]
    PathConfinement(String),
    #[error("invalid filename: {0}")]
    InvalidFilename(String),
    #[error("invalid observation-identity state: {0}")]
    ObservationState(String),
    #[error("observation-identity recovery required: {0}")]
    ObservationRecoveryRequired(String),
    #[error("observation-identity capacity exceeded: {0}")]
    ObservationCapacityExceeded(String),
}

impl From<rusqlite::Error> for RegistryError {
    fn from(e: rusqlite::Error) -> Self {
        RegistryError::Sql(e.to_string())
    }
}

impl From<serde_json::Error> for RegistryError {
    fn from(e: serde_json::Error) -> Self {
        RegistryError::Serde(e.to_string())
    }
}

impl ComponentRegistry {
    /// Open or create a SQLite-backed observation registry.
    pub async fn open_in(trusted_root: &Path, db_filename: &str) -> Result<Self, RegistryError> {
        validate_db_filename(db_filename)?;

        let canonical_root = trusted_root
            .canonicalize()
            .map_err(|e| RegistryError::Io(format!("canonicalize trusted_root: {e}")))?;
        if !canonical_root.is_dir() {
            return Err(RegistryError::PathConfinement(format!(
                "trusted_root {} is not a directory",
                canonical_root.display()
            )));
        }
        let final_path: PathBuf = canonical_root.join(db_filename);
        if !final_path.starts_with(&canonical_root) {
            return Err(RegistryError::PathConfinement(format!(
                "joined path {} escapes trusted_root {}",
                final_path.display(),
                canonical_root.display()
            )));
        }

        if let Ok(meta) = tokio::fs::symlink_metadata(&final_path).await {
            if meta.file_type().is_symlink() {
                return Err(RegistryError::PathConfinement(format!(
                    "registry leaf {} is a symlink; rejected",
                    final_path.display()
                )));
            }
        }

        let db_path = final_path.clone();
        let conn = tokio::task::spawn_blocking(move || -> Result<Connection, RegistryError> {
            let c = Connection::open(&final_path)?;
            c.execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;
                 PRAGMA foreign_keys=ON;",
            )?;
            // Preserve an exact nonempty nine-column legacy preimage or an exact
            // CONTRACT-218 v1 33-object preimage until the authenticated provider
            // open has verified its roots/state-root and migrated it to v2.
            if !has_nonempty_exact_legacy_component_schema(&c)?
                && !is_exact_v1_observation_schema(&c)?
            {
                create_observation_foundation_schema(&c)?;
                let anchored: i64 = c.query_row(
                    "SELECT COUNT(*) FROM observation_identity_ledger WHERE singleton=1",
                    [],
                    |row| row.get(0),
                )?;
                if anchored != 0 {
                    verify_observation_schema_fingerprint(&c)?;
                }
            }
            verify_connection_pragmas(&c)?;
            Ok(c)
        })
        .await
        .map_err(|e| RegistryError::Io(format!("spawn_blocking join: {e}")))??;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path,
            observation_mutation_lock: Arc::new(Mutex::new(())),
            observation_provider_claimed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Canonical database path for composition-owned external anchoring and
    /// operational diagnostics. This grants no connection or mutation access.
    pub fn database_path(&self) -> &Path {
        &self.db_path
    }

    /// Issue the move-only greenfield witness only after the caller has taken
    /// this registry's mutation lock and the exact connected database has
    /// passed a complete emptiness scan.
    pub(crate) fn issue_verified_empty_genesis(
        &self,
        conn: &Connection,
        genesis: RegistryAnchorTuple,
    ) -> Result<VerifiedEmptyRegistryGenesis, RegistryError> {
        let connected_path: String = conn.query_row(
            "SELECT file FROM pragma_database_list WHERE name='main'",
            [],
            |row| row.get(0),
        )?;
        let connected_path = PathBuf::from(connected_path)
            .canonicalize()
            .map_err(|error| {
                RegistryError::Io(format!("canonicalize connected registry: {error}"))
            })?;
        let expected_path = self
            .db_path
            .canonicalize()
            .map_err(|error| RegistryError::Io(format!("canonicalize registry path: {error}")))?;
        if connected_path != expected_path {
            return Err(RegistryError::ObservationRecoveryRequired(
                "genesis scan was not run over the claimed registry database".to_owned(),
            ));
        }

        if sqlite_user_table_exists(conn, "components")? {
            return Err(RegistryError::ObservationRecoveryRequired(
                "greenfield witness requires a v2 identity registry without legacy components table"
                    .to_owned(),
            ));
        }

        for table in [
            "observation_identity_operations",
            "observation_identities",
            "observation_identity_authority",
            "observation_identity_operation_members",
            "observation_previsible_activations",
            "observation_termination_finalizations",
            "observation_carrier_migrations",
            "observation_carrier_migration_rows",
            "observation_persisted_keyring_entries",
            "observation_retained_carrier_metadata",
            "observation_identity_ledger",
        ] {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            let count: i64 = conn.query_row(&sql, [], |row| row.get(0))?;
            if count != 0 {
                return Err(RegistryError::ObservationRecoveryRequired(
                    "greenfield witness requires an empty identity registry".to_owned(),
                ));
            }
        }
        let previsible_capacity: (i64, i64, i64) = conn.query_row(
            "SELECT row_count,actual_encoded_bytes,future_reserved_bytes
             FROM observation_previsible_capacity WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let finalize_capacity: (i64, i64, i64) = conn.query_row(
            "SELECT row_count,actual_encoded_bytes,future_reserved_bytes
             FROM observation_termination_finalize_capacity WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if previsible_capacity != (0, 0, 0) || finalize_capacity != (0, 0, 0) {
            return Err(RegistryError::ObservationRecoveryRequired(
                "greenfield witness encountered nonzero capacity accounting".to_owned(),
            ));
        }
        let workspace_root = expected_path.parent().ok_or_else(|| {
            RegistryError::ObservationRecoveryRequired(
                "registry database has no canonical workspace parent".to_owned(),
            )
        })?;
        VerifiedEmptyRegistryGenesis::from_verified_empty_registry(
            genesis,
            workspace_root,
            &expected_path,
        )
        .map_err(|error| RegistryError::ObservationRecoveryRequired(error.to_string()))
    }

    /// Claim the one C218 provider/view allowed for this registry object.
    pub(crate) fn claim_observation_provider(&self) -> Result<(), RegistryError> {
        self.observation_provider_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| {
                RegistryError::ObservationState(
                    "a CONTRACT-218 provider is already attached to this registry".to_owned(),
                )
            })
    }

    pub(crate) fn release_observation_provider(&self) {
        self.observation_provider_claimed
            .store(false, Ordering::Release);
    }

    /// Snapshot every live visible Agent's declared `sensitive_params`, keyed by
    /// `agent_id`. Only Agents declaring a non-empty list are included.
    pub async fn sensitive_params_snapshot(
        &self,
    ) -> Result<HashMap<String, Vec<String>>, RegistryError> {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(
            move || -> Result<HashMap<String, Vec<String>>, RegistryError> {
                let conn = conn.blocking_lock();
                if !sqlite_user_table_exists(&conn, "observation_identities")?
                    || is_exact_v1_observation_schema(&conn)?
                {
                    return Ok(HashMap::new());
                }
                let mut stmt = conn.prepare(
                    "SELECT id, sensitive_params
                 FROM observation_identities
                 WHERE class='agent' AND lifecycle_state='live' AND catalog_visible=1
                 ORDER BY id COLLATE BINARY",
                )?;
                let mut rows = stmt.query([])?;
                let mut out = HashMap::new();
                while let Some(row) = rows.next()? {
                    let id: String = row.get(0)?;
                    let blob: Vec<u8> = row.get(1)?;
                    let names = decode_sensitive_params_blob(&blob)?;
                    if !names.is_empty() {
                        out.insert(id, names);
                    }
                }
                Ok(out)
            },
        )
        .await
        .map_err(|e| RegistryError::Io(format!("spawn_blocking join: {e}")))?
    }

    /// Reconcile an initialized external monotonic anchor (`PendingCurrent` /
    /// `SelectedNext` -> `CompactCurrent`) against this registry's durable
    /// `observation_identity_ledger` row before external keyring/role manifests
    /// run startup crash recovery. Returns `Ok(None)` only when no durable
    /// SQLite ledger row exists yet (greenfield pre-genesis).
    pub async fn reconcile_external_anchor_if_initialized(
        &self,
        anchor: Arc<dyn crate::observation_anchor::RegistryAnchorTransaction>,
    ) -> Result<Option<RegistryAnchorTuple>, RegistryError> {
        let mutation_lock = Arc::clone(&self.observation_mutation_lock);
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(
            move || -> Result<Option<RegistryAnchorTuple>, RegistryError> {
                let _guard = mutation_lock.blocking_lock();
                let conn = conn.blocking_lock();
                if !sqlite_user_table_exists(&conn, "observation_identity_ledger")? {
                    return Ok(None);
                }
                crate::sensitive_params::reconcile_external_anchor_for_registry(
                    &conn,
                    anchor.as_ref(),
                )
                .map_err(|error| RegistryError::ObservationRecoveryRequired(error.to_string()))
            },
        )
        .await
        .map_err(|e| RegistryError::Io(format!("spawn_blocking join: {e}")))?
    }
}

fn decode_sensitive_params_blob(blob: &[u8]) -> Result<Vec<String>, RegistryError> {
    if blob.len() < 4 {
        return Err(RegistryError::ObservationRecoveryRequired(
            "sensitive_params blob truncated".to_owned(),
        ));
    }
    let count = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    let mut offset = 4_usize;
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let end_len = offset.checked_add(4).ok_or_else(|| {
            RegistryError::ObservationRecoveryRequired(
                "sensitive_params length overflow".to_owned(),
            )
        })?;
        let len_bytes = blob.get(offset..end_len).ok_or_else(|| {
            RegistryError::ObservationRecoveryRequired(
                "sensitive_params entry truncated".to_owned(),
            )
        })?;
        let len =
            u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
        offset = end_len;
        let end_str = offset.checked_add(len).ok_or_else(|| {
            RegistryError::ObservationRecoveryRequired("sensitive_params value overflow".to_owned())
        })?;
        let raw = blob.get(offset..end_str).ok_or_else(|| {
            RegistryError::ObservationRecoveryRequired(
                "sensitive_params value truncated".to_owned(),
            )
        })?;
        let name = std::str::from_utf8(raw).map_err(|_| {
            RegistryError::ObservationRecoveryRequired("sensitive_params invalid UTF-8".to_owned())
        })?;
        names.push(name.to_owned());
        offset = end_str;
    }
    if offset != blob.len() {
        return Err(RegistryError::ObservationRecoveryRequired(
            "sensitive_params trailing bytes".to_owned(),
        ));
    }
    Ok(names)
}

fn sqlite_user_table_exists(conn: &Connection, name: &str) -> Result<bool, RegistryError> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
        params![name],
        |row| row.get(0),
    )?;
    Ok(exists != 0)
}

fn verify_connection_pragmas(conn: &Connection) -> Result<(), RegistryError> {
    let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    let synchronous: i64 = conn.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
    let foreign_keys: i64 = conn.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("wal") || synchronous != 2 || foreign_keys != 1 {
        return Err(RegistryError::ObservationRecoveryRequired(format!(
            "required SQLite pragmas not active (journal_mode={journal_mode}, synchronous={synchronous}, foreign_keys={foreign_keys})"
        )));
    }
    Ok(())
}

/// Reject normal provider attach on an unmigrated legacy `components` table.
pub(crate) fn reject_unmigrated_legacy_component_schema(
    conn: &Connection,
) -> Result<(), RegistryError> {
    if sqlite_user_table_exists(conn, "components")? {
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM components", [], |row| row.get(0))?;
        if count != 0 {
            return Err(RegistryError::ObservationRecoveryRequired(
                "nonempty legacy component registry requires authenticated migration".to_owned(),
            ));
        }
        conn.execute_batch(
            "DROP INDEX IF EXISTS idx_components_next_fire;
             DROP INDEX IF EXISTS idx_components_id;
             DROP TABLE IF EXISTS components;",
        )?;
        if sqlite_user_table_exists(conn, "sqlite_sequence")? {
            conn.execute("DELETE FROM sqlite_sequence WHERE name='components'", [])?;
        }
    }
    verify_observation_schema_fingerprint(conn)
}

/// Drop the legacy `components` table only after the scheduler migration owner
/// has independently decoded and authenticated every source row into `v2` Agent identities.
pub(crate) fn migrate_legacy_component_schema(conn: &Connection) -> Result<(), RegistryError> {
    conn.execute_batch(
        "DROP INDEX IF EXISTS idx_components_next_fire;
         DROP INDEX IF EXISTS idx_components_id;
         DROP TABLE IF EXISTS components;",
    )?;
    if sqlite_user_table_exists(conn, "sqlite_sequence")? {
        conn.execute("DELETE FROM sqlite_sequence WHERE name='components'", [])?;
    }
    verify_observation_schema_fingerprint(conn)
}

/// Install the durable CONTRACT-218 v2 provider foundation.
pub(crate) fn create_observation_foundation_schema(conn: &Connection) -> Result<(), RegistryError> {
    conn.execute_batch(include_str!("observation_schema.sql"))?;
    Ok(())
}

/// Verify the exact persistent SQLite object graph used by the anchored
/// observation registry.
pub(crate) fn verify_observation_schema_fingerprint(
    conn: &Connection,
) -> Result<(), RegistryError> {
    static EXPECTED: OnceLock<Result<Vec<CanonicalSchemaObject>, String>> = OnceLock::new();
    let expected = EXPECTED.get_or_init(|| {
        let reference = Connection::open_in_memory().map_err(|error| error.to_string())?;
        create_observation_foundation_schema(&reference).map_err(|error| error.to_string())?;
        let objects =
            read_canonical_schema_objects(&reference).map_err(|error| error.to_string())?;
        let fingerprint = canonical_schema_fingerprint(&objects)?;
        if fingerprint != OBSERVATION_SCHEMA_FINGERPRINT {
            return Err(format!(
                "canonical observation DDL differs from pinned fingerprint: {fingerprint:?}"
            ));
        }
        Ok(objects)
    });
    let expected = expected.as_ref().map_err(|error| {
        RegistryError::ObservationRecoveryRequired(format!(
            "canonical observation schema reference failed: {error}"
        ))
    })?;
    let observed = read_canonical_schema_objects(conn)?;
    if observed != *expected {
        let first_difference = observed
            .iter()
            .zip(expected.iter())
            .position(|(left, right)| left != right)
            .unwrap_or_else(|| observed.len().min(expected.len()));
        return Err(RegistryError::ObservationRecoveryRequired(format!(
            "observation sqlite_master fingerprint mismatch at object {first_difference} (observed {}, expected {})",
            observed.len(),
            expected.len()
        )));
    }
    Ok(())
}

/// Return `true` iff `conn` matches the exact unmodified CONTRACT-218 v1
/// SQLite schema fingerprint (`Along <= 0.1.86` / `OSS <= v0.1.91`, 34 raw
/// `sqlite_master` objects including `sqlite_sequence`, which `v2`'s filtered
/// `read_canonical_schema_objects` reported as `observed 33, expected 29`).
pub(crate) fn is_exact_v1_observation_schema(conn: &Connection) -> Result<bool, RegistryError> {
    let observed = read_raw_schema_objects(conn)?;
    if observed.len() != 34 {
        return Ok(false);
    }
    let fingerprint = canonical_schema_fingerprint_with_domain(
        &observed,
        OBSERVATION_SCHEMA_V1_FINGERPRINT_DOMAIN,
    )
    .map_err(RegistryError::ObservationRecoveryRequired)?;
    Ok(fingerprint == OBSERVATION_SCHEMA_V1_FINGERPRINT)
}

fn read_raw_schema_objects(conn: &Connection) -> Result<Vec<CanonicalSchemaObject>, RegistryError> {
    let mut statement = conn.prepare(
        "SELECT type,name,tbl_name,sql
         FROM sqlite_master
         ORDER BY type COLLATE BINARY,name COLLATE BINARY,tbl_name COLLATE BINARY",
    )?;
    let objects = statement
        .query_map([], |row| {
            Ok(CanonicalSchemaObject {
                object_type: row.get(0)?,
                name: row.get(1)?,
                table_name: row.get(2)?,
                sql: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(RegistryError::from)?;
    Ok(objects)
}

fn canonical_schema_fingerprint(objects: &[CanonicalSchemaObject]) -> Result<[u8; 32], String> {
    canonical_schema_fingerprint_with_domain(objects, OBSERVATION_SCHEMA_FINGERPRINT_DOMAIN)
}

fn canonical_schema_fingerprint_with_domain(
    objects: &[CanonicalSchemaObject],
    domain: &[u8],
) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    let count = u32::try_from(objects.len())
        .map_err(|_| "sqlite_master object count exceeds u32".to_owned())?;
    hasher.update(count.to_be_bytes());
    for object in objects {
        hash_schema_field(&mut hasher, object.object_type.as_bytes())?;
        hash_schema_field(&mut hasher, object.name.as_bytes())?;
        hash_schema_field(&mut hasher, object.table_name.as_bytes())?;
        match object.sql.as_deref() {
            None => hasher.update([0]),
            Some(sql) => {
                hasher.update([1]);
                hash_schema_field(&mut hasher, sql.as_bytes())?;
            }
        }
    }
    Ok(hasher.finalize().into())
}

fn hash_schema_field(hasher: &mut Sha256, bytes: &[u8]) -> Result<(), String> {
    let len =
        u32::try_from(bytes.len()).map_err(|_| "sqlite_master field exceeds u32".to_owned())?;
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

fn read_canonical_schema_objects(
    conn: &Connection,
) -> Result<Vec<CanonicalSchemaObject>, RegistryError> {
    let mut statement = conn.prepare(
        "SELECT type,name,tbl_name,sql
         FROM sqlite_master
         WHERE NOT (
             type='table'
             AND name='sqlite_sequence'
             AND tbl_name='sqlite_sequence'
             AND sql='CREATE TABLE sqlite_sequence(name,seq)'
         )
         ORDER BY type COLLATE BINARY,name COLLATE BINARY,tbl_name COLLATE BINARY",
    )?;
    let objects = statement
        .query_map([], |row| {
            Ok(CanonicalSchemaObject {
                object_type: row.get(0)?,
                name: row.get(1)?,
                table_name: row.get(2)?,
                sql: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(RegistryError::from)?;
    Ok(objects)
}

fn has_nonempty_exact_legacy_component_schema(conn: &Connection) -> Result<bool, RegistryError> {
    const COLUMNS: [(&str, &str, i64, i64); 9] = [
        ("seq", "INTEGER", 0, 1),
        ("id", "TEXT", 1, 0),
        ("component_type", "TEXT", 1, 0),
        ("submit_config_json", "TEXT", 1, 0),
        ("submitter", "TEXT", 1, 0),
        ("submitted_at_ms", "INTEGER", 1, 0),
        ("interval_ms", "INTEGER", 0, 0),
        ("expected_next_fire_at_ms", "INTEGER", 0, 0),
        ("last_fire_at_ms", "INTEGER", 0, 0),
    ];
    let mut stmt = conn.prepare("PRAGMA table_info(components)")?;
    let observed = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let exact = observed.len() == COLUMNS.len()
        && observed
            .iter()
            .zip(COLUMNS)
            .all(|((name, kind, not_null, primary_key), expected)| {
                (name.as_str(), kind.as_str(), *not_null, *primary_key) == expected
            });
    if !exact {
        return Ok(false);
    }
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM components", [], |row| row.get(0))?;
    Ok(count > 0)
}

/// Force the SQLite durability boundary required before the external selector
/// may move from current to next.
pub(crate) fn checkpoint_and_sync_registry(
    conn: &Connection,
    db_path: &Path,
) -> Result<(), RegistryError> {
    let (busy, _log_frames, _checkpointed): (i64, i64, i64) =
        conn.query_row("PRAGMA wal_checkpoint(FULL)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    if busy != 0 {
        return Err(RegistryError::ObservationRecoveryRequired(
            "WAL checkpoint reported busy frames".to_owned(),
        ));
    }

    std::fs::OpenOptions::new()
        .read(true)
        .open(db_path)
        .and_then(|f| f.sync_all())
        .map_err(|e| RegistryError::Io(format!("sync registry database: {e}")))?;

    let mut wal_name = db_path.as_os_str().to_os_string();
    wal_name.push("-wal");
    let wal_path = PathBuf::from(wal_name);
    if wal_path.exists() {
        std::fs::OpenOptions::new()
            .read(true)
            .open(&wal_path)
            .and_then(|f| f.sync_all())
            .map_err(|e| RegistryError::Io(format!("sync registry WAL: {e}")))?;
    }
    if let Some(parent) = db_path.parent() {
        std::fs::File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|e| RegistryError::Io(format!("sync registry directory: {e}")))?;
    }
    Ok(())
}

/// Grammar gate for `db_filename`: ASCII alphanumeric + `.` + `_` + `-`, no
/// leading dot, not `.` / `..` / empty.
fn validate_db_filename(name: &str) -> Result<(), RegistryError> {
    if name.is_empty() {
        return Err(RegistryError::InvalidFilename(
            "db_filename must not be empty".to_owned(),
        ));
    }
    if name == "." || name == ".." {
        return Err(RegistryError::InvalidFilename(format!(
            "db_filename {name:?} is reserved"
        )));
    }
    if name.starts_with('.') {
        return Err(RegistryError::InvalidFilename(format!(
            "db_filename {name:?} must not start with '.'"
        )));
    }
    for c in name.chars() {
        let ok = c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-';
        if !ok {
            return Err(RegistryError::InvalidFilename(format!(
                "db_filename {name:?} contains invalid character {c:?}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, serde::Deserialize, Eq, PartialEq)]
    struct TestOwnedSchemaObject {
        #[serde(rename = "type")]
        object_type: String,
        name: String,
        tbl_name: String,
        sql: Option<String>,
    }

    fn test_owned_schema_objects() -> Vec<TestOwnedSchemaObject> {
        serde_json::from_str(include_str!(
            "../tests/fixtures/observation_sqlite_master_v2.json"
        ))
        .expect("ratified test-owned sqlite_master v2 fixture remains valid JSON")
    }

    fn append_test_owned_schema_field(preimage: &mut Vec<u8>, field: &[u8]) {
        let len = u32::try_from(field.len()).expect("test-owned schema field fits u32");
        preimage.extend_from_slice(&len.to_be_bytes());
        preimage.extend_from_slice(field);
    }

    fn encode_test_owned_schema_preimage(objects: &[TestOwnedSchemaObject]) -> Vec<u8> {
        let mut preimage = b"advance.contract218.sqlite-master-schema.v2\0".to_vec();
        let count = u32::try_from(objects.len()).expect("test-owned object count fits u32");
        preimage.extend_from_slice(&count.to_be_bytes());
        for object in objects {
            append_test_owned_schema_field(&mut preimage, object.object_type.as_bytes());
            append_test_owned_schema_field(&mut preimage, object.name.as_bytes());
            append_test_owned_schema_field(&mut preimage, object.tbl_name.as_bytes());
            match object.sql.as_deref() {
                None => preimage.push(0),
                Some(sql) => {
                    preimage.push(1);
                    append_test_owned_schema_field(&mut preimage, sql.as_bytes());
                }
            }
        }
        preimage
    }

    fn exact_observation_schema() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        create_observation_foundation_schema(&connection).unwrap();
        verify_observation_schema_fingerprint(&connection).unwrap();
        connection
    }

    #[test]
    fn validate_db_filename_accepts_simple() {
        assert!(validate_db_filename("components.db").is_ok());
        assert!(validate_db_filename("a_1-2.db").is_ok());
    }

    #[test]
    fn validate_db_filename_rejects_dot_dot() {
        assert!(validate_db_filename("..").is_err());
        assert!(validate_db_filename(".").is_err());
        assert!(validate_db_filename("").is_err());
    }

    #[test]
    fn validate_db_filename_rejects_leading_dot() {
        assert!(validate_db_filename(".hidden").is_err());
    }

    #[test]
    fn validate_db_filename_rejects_separators() {
        assert!(validate_db_filename("../escape.db").is_err());
        assert!(validate_db_filename("sub/foo.db").is_err());
    }

    #[test]
    fn exact_sqlite_master_allowlist_accepts_only_the_target_schema() {
        let connection = exact_observation_schema();
        assert!(verify_observation_schema_fingerprint(&connection).is_ok());
    }

    #[test]
    fn canonical_sqlite_master_fingerprint_matches_pinned_digest() {
        const TEST_OWNED_DIGEST: [u8; 32] = [
            0x88, 0x6b, 0x30, 0x75, 0x0a, 0x41, 0xd1, 0x9a, 0x52, 0x09, 0xca, 0x7d, 0x61, 0x31,
            0xfd, 0x06, 0x06, 0x2a, 0x6c, 0x0b, 0x89, 0x40, 0xd9, 0x97, 0xbd, 0x5d, 0x4a, 0x74,
            0xcc, 0xc4, 0xb8, 0xbe,
        ];
        let objects = test_owned_schema_objects();
        assert_eq!(objects.len(), 29);
        let observed: [u8; 32] = Sha256::digest(encode_test_owned_schema_preimage(&objects)).into();
        assert_eq!(observed, TEST_OWNED_DIGEST);
    }

    #[test]
    fn production_sqlite_master_matches_test_owned_literal_objects() {
        let connection = exact_observation_schema();
        let mut statement = connection
            .prepare(
                "SELECT type,name,tbl_name,sql
                   FROM sqlite_master
                  WHERE NOT (
                      type='table'
                      AND name='sqlite_sequence'
                      AND tbl_name='sqlite_sequence'
                      AND sql='CREATE TABLE sqlite_sequence(name,seq)'
                  )
                  ORDER BY type COLLATE BINARY,name COLLATE BINARY,tbl_name COLLATE BINARY",
            )
            .unwrap();
        let observed = statement
            .query_map([], |row| {
                Ok(TestOwnedSchemaObject {
                    object_type: row.get(0)?,
                    name: row.get(1)?,
                    tbl_name: row.get(2)?,
                    sql: row.get(3)?,
                })
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(observed, test_owned_schema_objects());
    }

    #[test]
    fn extra_trigger_and_rogue_identity_injector_reject_before_use() {
        let connection = exact_observation_schema();
        connection
            .execute_batch(
                "CREATE TRIGGER rogue_identity_after_operation
                 AFTER INSERT ON observation_identity_operations
                 BEGIN
                   INSERT OR IGNORE INTO observation_identity_authority
                     (id,class,last_incarnation,last_declaration_digest)
                   VALUES ('rogue','agent',1,zeroblob(32));
                 END;",
            )
            .unwrap();
        assert!(matches!(
            verify_observation_schema_fingerprint(&connection),
            Err(RegistryError::ObservationRecoveryRequired(_))
        ));
    }

    #[test]
    fn altered_or_extra_index_rejects_with_identical_rows() {
        let connection = exact_observation_schema();
        connection
            .execute_batch(
                "CREATE INDEX unexpected_identity_phase
                   ON observation_identities(lifecycle_state);",
            )
            .unwrap();
        assert!(matches!(
            verify_observation_schema_fingerprint(&connection),
            Err(RegistryError::ObservationRecoveryRequired(_))
        ));
    }

    #[test]
    fn weakened_check_foreign_key_or_strict_ddl_rejects() {
        for removed in [
            " CHECK (incarnation > 0)",
            " FOREIGN KEY(operation_id) REFERENCES observation_identity_operations(operation_id)\n      ON DELETE RESTRICT",
            " STRICT",
        ] {
            let connection = exact_observation_schema();
            let sql: String = connection
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='observation_identities'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let weakened = sql.replacen(removed, "", 1);
            assert_ne!(weakened, sql, "test DDL fragment was not present: {removed:?}");
            connection
                .execute_batch("PRAGMA writable_schema=ON;")
                .unwrap();
            connection
                .execute(
                    "UPDATE sqlite_master SET sql=?1 WHERE type='table' AND name='observation_identities'",
                    params![weakened],
                )
                .unwrap();
            connection
                .execute_batch("PRAGMA writable_schema=OFF;")
                .unwrap();
            assert!(matches!(
                verify_observation_schema_fingerprint(&connection),
                Err(RegistryError::ObservationRecoveryRequired(_))
            ));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn offline_schema_trigger_tamper_rejects_before_registry_open() {
        let temporary = tempfile::tempdir().unwrap();
        let registry = ComponentRegistry::open_in(temporary.path(), "components.db")
            .await
            .unwrap();
        {
            let connection = registry.conn.lock().await;
            verify_observation_schema_fingerprint(&connection).unwrap();
            connection
                .execute(
                    "INSERT INTO observation_identity_ledger
                       (singleton,registry_instance_id,committed_sequence,
                        committed_head_digest,committed_state_root,committed_keyring_root,
                        committed_role_allocation_root,migration_digest)
                     VALUES (1,?1,0,?2,?2,?2,?2,?2)",
                    params![[1_u8; 16].as_slice(), [2_u8; 32].as_slice()],
                )
                .unwrap();
        }
        let database_path = registry.database_path().to_path_buf();
        drop(registry);

        let connection = Connection::open(&database_path).unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER offline_rogue_identity
                 AFTER INSERT ON observation_identity_operations
                 BEGIN
                   INSERT OR IGNORE INTO observation_identity_authority
                     (id,class,last_incarnation,last_declaration_digest)
                   VALUES ('offline-rogue','agent',1,zeroblob(32));
                 END;",
            )
            .unwrap();
        drop(connection);

        assert!(matches!(
            ComponentRegistry::open_in(temporary.path(), "components.db").await,
            Err(RegistryError::ObservationRecoveryRequired(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn exact_v1_schema_matches_pinned_fingerprint_and_opens_before_provider_upgrade() {
        let temporary = tempfile::tempdir().unwrap();
        let db_path = temporary.path().join("components.db");
        {
            let connection = Connection::open(&db_path).unwrap();
            connection
                .execute_batch(
                    "PRAGMA journal_mode=WAL;
                     PRAGMA synchronous=FULL;
                     PRAGMA foreign_keys=ON;",
                )
                .unwrap();
            install_exact_v1_observation_schema_for_test(&connection).unwrap();
            assert!(is_exact_v1_observation_schema(&connection).unwrap());
            assert_eq!(
                read_canonical_schema_objects(&connection).unwrap().len(),
                33
            );
            connection
                .execute(
                    "INSERT INTO observation_identity_ledger
                       (singleton,registry_instance_id,committed_sequence,
                        committed_head_digest,committed_state_root,committed_keyring_root,
                        committed_role_allocation_root,migration_digest)
                     VALUES (1,?1,0,?2,?2,?2,?2,?2)",
                    params![[1_u8; 16].as_slice(), [2_u8; 32].as_slice()],
                )
                .unwrap();
        }

        let registry = ComponentRegistry::open_in(temporary.path(), "components.db")
            .await
            .expect("exact v1 registry must open cleanly so provider upgrade can run");
        assert!(registry
            .sensitive_params_snapshot()
            .await
            .unwrap()
            .is_empty());
        drop(registry);

        let connection = Connection::open(&db_path).unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER offline_v1_rogue_identity
                 AFTER INSERT ON observation_identity_operations
                 BEGIN
                   INSERT OR IGNORE INTO observation_identity_authority
                     (id,class,last_incarnation,last_declaration_digest)
                   VALUES ('offline-rogue','agent',1,zeroblob(32));
                 END;",
            )
            .unwrap();
        drop(connection);

        assert!(matches!(
            ComponentRegistry::open_in(temporary.path(), "components.db").await,
            Err(RegistryError::ObservationRecoveryRequired(_))
        ));
    }
}

#[cfg(any(test, feature = "test-support"))]
const OBSERVATION_V1_COMPONENT_SCHEMA_SQL_FOR_TEST: &str =
    "DROP INDEX IF EXISTS idx_components_next_fire;
     DROP INDEX IF EXISTS idx_components_id;
     DROP TABLE components;
     CREATE TABLE components (
        seq INTEGER PRIMARY KEY AUTOINCREMENT CHECK (seq > 0),
        id TEXT NOT NULL UNIQUE CHECK (
            length(CAST(id AS BLOB)) BETWEEN 1 AND 256
        ),
        component_type TEXT NOT NULL CHECK (
            component_type IN ('cron','watcher','daemon','task')
        ),
        submit_config_json TEXT NOT NULL CHECK (json_valid(submit_config_json)),
        submitter TEXT NOT NULL,
        submitted_at_ms INTEGER NOT NULL CHECK (submitted_at_ms >= 0),
        interval_ms INTEGER CHECK (interval_ms IS NULL OR interval_ms > 0),
        expected_next_fire_at_ms INTEGER CHECK (
            expected_next_fire_at_ms IS NULL OR expected_next_fire_at_ms >= 0
        ),
        last_fire_at_ms INTEGER CHECK (
            last_fire_at_ms IS NULL OR last_fire_at_ms >= 0
        ),
        sensitive_params BLOB NOT NULL CHECK (
            typeof(sensitive_params)='blob' AND
            length(sensitive_params) BETWEEN 4 AND 8452
        ),
        identity_incarnation INTEGER NOT NULL CHECK (identity_incarnation > 0),
        declaration_digest BLOB NOT NULL CHECK (
            typeof(declaration_digest)='blob' AND length(declaration_digest)=32
        ),
        lifecycle_state TEXT NOT NULL CHECK (
            lifecycle_state IN ('live','terminating','tombstoned')
        ),
        catalog_visible INTEGER NOT NULL CHECK (catalog_visible IN (0,1)),
        operation_id TEXT CHECK (
            operation_id IS NULL OR
            length(CAST(operation_id AS BLOB)) BETWEEN 1 AND 256
        ),
        tombstoned_at_ms INTEGER CHECK (
            tombstoned_at_ms IS NULL OR tombstoned_at_ms >= 0
        ),
        retain_until_ms INTEGER CHECK (
            retain_until_ms IS NULL OR retain_until_ms >= 0
        ),
        CHECK (lifecycle_state='live' OR catalog_visible=0),
        CHECK (
            (lifecycle_state='live' AND tombstoned_at_ms IS NULL AND
             retain_until_ms IS NULL)
            OR
            (lifecycle_state='terminating' AND operation_id IS NOT NULL AND
             tombstoned_at_ms IS NULL AND retain_until_ms IS NOT NULL)
            OR
            (lifecycle_state='tombstoned' AND operation_id IS NOT NULL AND
             tombstoned_at_ms IS NOT NULL AND retain_until_ms >= tombstoned_at_ms)
        ),
        FOREIGN KEY(operation_id)
            REFERENCES observation_identity_operations(operation_id)
            ON DELETE RESTRICT
     ) STRICT;
     CREATE INDEX idx_components_next_fire ON components(expected_next_fire_at_ms);
     CREATE INDEX idx_components_id ON components(id);";

/// Install the exact `1dfe3bb8` CONTRACT-218 v1 34-raw-object (`33` non-sequence)
/// SQLite schema for upgrade regression tests.
#[cfg(any(test, feature = "test-support"))]
pub fn install_exact_v1_observation_schema_for_test(
    conn: &Connection,
) -> Result<(), RegistryError> {
    conn.execute_batch("CREATE TABLE components (seq INTEGER);")?;
    conn.execute_batch(include_str!("observation_schema_v1_test_fixture.sql"))?;
    conn.execute_batch(OBSERVATION_V1_COMPONENT_SCHEMA_SQL_FOR_TEST)?;
    if !is_exact_v1_observation_schema(conn)? {
        return Err(RegistryError::ObservationRecoveryRequired(
            "installed v1 test fixture did not match OBSERVATION_SCHEMA_V1_FINGERPRINT".to_owned(),
        ));
    }
    Ok(())
}

/// Convert a stopped `v2` SQLite registry database at `db_path` into an exact
/// CONTRACT-218 `v1` database (optionally inserting a legacy `cron` component
/// row across `components` and `observation_*`) and return `(v1_ledger_tuple, v1_state_root)`.
#[cfg(any(test, feature = "test-support"))]
pub fn downgrade_v2_database_to_exact_v1_for_test(
    db_path: &Path,
    insert_legacy_cron_component: bool,
) -> Result<(RegistryAnchorTuple, [u8; 32]), String> {
    use rusqlite::{params_from_iter, types::Value};

    fn dump_rows(conn: &Connection, sql: &str, cols: usize) -> Result<Vec<Vec<Value>>, String> {
        let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let mut vals = Vec::with_capacity(cols);
            for i in 0..cols {
                vals.push(row.get::<_, Value>(i).map_err(|e| e.to_string())?);
            }
            out.push(vals);
        }
        Ok(out)
    }

    fn restore_rows(conn: &Connection, sql: &str, rows: &[Vec<Value>]) -> Result<(), String> {
        let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
        for row in rows {
            stmt.execute(params_from_iter(row.iter()))
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         PRAGMA foreign_keys=ON;",
    )
    .map_err(|e| e.to_string())?;

    let ledger = conn
        .query_row(
            "SELECT registry_instance_id,committed_sequence,committed_head_digest,
                    committed_state_root,committed_keyring_root,
                    committed_role_allocation_root,migration_digest
             FROM observation_identity_ledger WHERE singleton=1",
            [],
            |row| {
                Ok(RegistryAnchorTuple {
                    registry_instance: row
                        .get::<_, Vec<u8>>(0)?
                        .try_into()
                        .expect("16-byte instance"),
                    sequence: row.get::<_, i64>(1)? as u64,
                    head: row.get::<_, Vec<u8>>(2)?.try_into().expect("32-byte head"),
                    state_root: row
                        .get::<_, Vec<u8>>(3)?
                        .try_into()
                        .expect("32-byte state_root"),
                    keyring_root: row
                        .get::<_, Vec<u8>>(4)?
                        .try_into()
                        .expect("32-byte keyring_root"),
                    role_allocation_root: row
                        .get::<_, Vec<u8>>(5)?
                        .try_into()
                        .expect("32-byte role_root"),
                    migration_digest: row
                        .get::<_, Vec<u8>>(6)?
                        .try_into()
                        .expect("32-byte migration_digest"),
                })
            },
        )
        .map_err(|e| e.to_string())?;

    let ops = dump_rows(
        &conn,
        "SELECT operation_id,kind,phase,is_active,retain_until_ms,termination_emission_receipt_set_digest FROM observation_identity_operations",
        6,
    )?;
    let auth = dump_rows(
        &conn,
        "SELECT id,class,last_incarnation,last_declaration_digest FROM observation_identity_authority",
        4,
    )?;
    let ids = dump_rows(
        &conn,
        "SELECT id,class,incarnation,declaration_digest,lifecycle_state,catalog_visible,operation_id,tombstoned_at_ms,retain_until_ms FROM observation_identities",
        9,
    )?;
    let members = dump_rows(
        &conn,
        "SELECT operation_id,identity_id,identity_class,identity_incarnation,declaration_digest,termination_subject_receipt_digest,termination_emission_receipt_digest,gc_subject_receipt_digest,gc_reference_scan_digest,gc_challenge_nonce,gc_tombstone_state_root,gc_operation_boot,gc_phase,gc_generation,gc_registry_sequence,gc_challenge_consumed,is_active FROM observation_identity_operation_members",
        17,
    )?;
    let acts = dump_rows(
        &conn,
        "SELECT activation_nonce,boot_id,registry_instance_id,role,operation_id,operation_kind,identity_id,identity_class,identity_incarnation,declaration_digest,registry_sequence,phase,subject_receipt_digest,table_receipt_digest,lifecycle_receipt_digest,subject_absence_digest,table_absence_digest,lifecycle_absence_digest,ready_proof_nonce,abort_proof_nonce,rejection_nonce,recovery_nonce,updated_sequence,terminal_at_ms,audit_checkpoint_sequence,encoded_bytes,future_reserved_bytes FROM observation_previsible_activations",
        27,
    )?;
    let pre_cap = dump_rows(
        &conn,
        "SELECT singleton,row_count,actual_encoded_bytes,future_reserved_bytes FROM observation_previsible_capacity",
        4,
    )?;
    let fins = dump_rows(
        &conn,
        "SELECT operation_id,operation_kind,registry_instance_id,operation_boot_id,prepare_ack_digest,prepare_ack_nonce,prepare_sequence,member_set_digest,phase,cleanup_receipt_digest,cleanup_high_water_digest,cleanup_receipt_set_digest,cleanup_nonce,finalize_recovery_nonce,finalize_sequence,finalize_ack_digest,terminal_at_ms,audit_checkpoint_sequence,encoded_bytes,future_reserved_bytes FROM observation_termination_finalizations",
        20,
    )?;
    let fin_cap = dump_rows(
        &conn,
        "SELECT singleton,row_count,actual_encoded_bytes,future_reserved_bytes FROM observation_termination_finalize_capacity",
        4,
    )?;
    let keys = dump_rows(
        &conn,
        "SELECT key_id,status,master_key_epoch,last_issued_at_ms,sqlite_scan_sequence,jsonl_inventory_digest,jsonl_segment_count,jsonl_byte_count,retention_high_water_ms FROM observation_persisted_keyring_entries",
        9,
    )?;
    let head_ctx = dump_rows(
        &conn,
        "SELECT singleton,current_marker_root,current_manifest_key_epoch FROM observation_registry_head_context",
        3,
    )?;

    conn.execute_batch(
        "DROP TABLE IF EXISTS observation_retained_carrier_metadata;
         DROP TABLE IF EXISTS observation_carrier_migration_rows;
         DROP TABLE IF EXISTS observation_carrier_migrations;
         DROP TABLE IF EXISTS observation_termination_finalizations;
         DROP TABLE IF EXISTS observation_termination_finalize_capacity;
         DROP TABLE IF EXISTS observation_previsible_activations;
         DROP TABLE IF EXISTS observation_previsible_capacity;
         DROP INDEX IF EXISTS idx_observation_identity_one_active_operation;
         DROP TABLE IF EXISTS observation_identity_operation_members;
         DROP TABLE IF EXISTS observation_identities;
         DROP TABLE IF EXISTS observation_identity_authority;
         DROP TABLE IF EXISTS observation_identity_operations;
         DROP INDEX IF EXISTS idx_observation_one_signing_key;
         DROP TABLE IF EXISTS observation_persisted_keyring_entries;
         DROP TABLE IF EXISTS observation_identity_ledger;
         DROP TABLE IF EXISTS observation_registry_head_context;",
    )
    .map_err(|e| e.to_string())?;

    install_exact_v1_observation_schema_for_test(&conn).map_err(|e| e.to_string())?;

    restore_rows(
        &conn,
        "INSERT INTO observation_identity_operations VALUES (?1,?2,?3,?4,?5,?6)",
        &ops,
    )?;
    restore_rows(
        &conn,
        "INSERT INTO observation_identity_authority VALUES (?1,?2,?3,?4)",
        &auth,
    )?;
    restore_rows(
        &conn,
        "INSERT INTO observation_identities VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        &ids,
    )?;
    restore_rows(
        &conn,
        "INSERT INTO observation_identity_operation_members VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
        &members,
    )?;
    restore_rows(
        &conn,
        "INSERT INTO observation_previsible_activations VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27)",
        &acts,
    )?;
    conn.execute("DELETE FROM observation_previsible_capacity", [])
        .map_err(|e| e.to_string())?;
    restore_rows(
        &conn,
        "INSERT INTO observation_previsible_capacity VALUES (?1,?2,?3,?4)",
        &pre_cap,
    )?;
    restore_rows(
        &conn,
        "INSERT INTO observation_termination_finalizations VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
        &fins,
    )?;
    conn.execute("DELETE FROM observation_termination_finalize_capacity", [])
        .map_err(|e| e.to_string())?;
    restore_rows(
        &conn,
        "INSERT INTO observation_termination_finalize_capacity VALUES (?1,?2,?3,?4)",
        &fin_cap,
    )?;
    restore_rows(
        &conn,
        "INSERT INTO observation_persisted_keyring_entries VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        &keys,
    )?;
    restore_rows(
        &conn,
        "INSERT INTO observation_registry_head_context VALUES (?1,?2,?3)",
        &head_ctx,
    )?;

    if insert_legacy_cron_component {
        let comp_digest = [0x42_u8; 32];
        conn.execute(
            "INSERT INTO observation_identity_operations
                (operation_id,kind,phase,is_active,retain_until_ms,termination_emission_receipt_set_digest)
             VALUES ('op-legacy-cron','register-component','committed',0,NULL,NULL)",
            [],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO observation_identity_authority
                (id,class,last_incarnation,last_declaration_digest)
             VALUES ('legacy-cron-1','component',1,?1)",
            params![comp_digest.as_slice()],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO observation_identities
                (id,class,incarnation,declaration_digest,lifecycle_state,catalog_visible,operation_id,tombstoned_at_ms,retain_until_ms)
             VALUES ('legacy-cron-1','component',1,?1,'live',1,'op-legacy-cron',NULL,NULL)",
            params![comp_digest.as_slice()],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO observation_identity_operation_members
                (operation_id,identity_id,identity_class,identity_incarnation,declaration_digest,gc_phase,gc_generation,gc_challenge_consumed,is_active)
             VALUES ('op-legacy-cron','legacy-cron-1','component',1,?1,'idle',0,0,0)",
            params![comp_digest.as_slice()],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO components
                (id,component_type,submit_config_json,submitter,submitted_at_ms,interval_ms,expected_next_fire_at_ms,last_fire_at_ms,sensitive_params,identity_incarnation,declaration_digest,lifecycle_state,catalog_visible,operation_id,tombstoned_at_ms,retain_until_ms)
             VALUES ('legacy-cron-1','cron','{}','root',1000,60000,61000,NULL,X'00000000',1,?1,'live',1,'op-legacy-cron',NULL,NULL)",
            params![comp_digest.as_slice()],
        )
        .map_err(|e| e.to_string())?;
    }

    let v1_state_root = crate::registry_codec::compute_v1_state_root(&conn)?;
    if !is_exact_v1_observation_schema(&conn).map_err(|e| e.to_string())? {
        return Err("downgraded v1 DB lost exact v1 schema fingerprint".to_owned());
    }
    checkpoint_and_sync_registry(&conn, db_path).map_err(|e| e.to_string())?;
    Ok((ledger, v1_state_root))
}
