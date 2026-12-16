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
            // Preserve an exact nonempty nine-column legacy preimage until
            // the authenticated stopped migration has hashed it.
            if !has_nonempty_exact_legacy_component_schema(&c)? {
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
                if !sqlite_user_table_exists(&conn, "observation_identities")? {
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

fn canonical_schema_fingerprint(objects: &[CanonicalSchemaObject]) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    hasher.update(OBSERVATION_SCHEMA_FINGERPRINT_DOMAIN);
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
}
