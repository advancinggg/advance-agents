//! Declarative YAML + Runtime SQLite CAS Execution Storage (`CONTRACT-260`).
//!
//! - **Declarative spec** (Git-trackable): `<agent_ws>/.agent/executions.yaml` (atomic write).
//! - **Dynamic runtime state & CAS fire ledger** (local runtime, never tracked in Git):
//!   **`<home>/.runtime/executions.db`** (`UNIQUE(execution_id, slot_key)` with SQLite
//!   `BEGIN IMMEDIATE` compare-and-swap transactions).

use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use advance_shared_types::execution::{
    ExecutionFireRecord, ExecutionId, ExecutionPauseReason, ExecutionRuntimeStatus, ExecutionSpec,
    ExecutionsDocument, Lifecycle, MisfirePolicy, TimeTrigger, Trigger, DEFAULT_MAX_LATENESS_MS,
};
use rusqlite::{params, Connection, OptionalExtension};

use crate::execution_cron::ParsedCron;

/// Canonical runtime-local SQLite path relative to `<home>`.
pub const EXECUTIONS_DB_REL_PATH: &str = ".runtime/executions.db";

/// Canonical Git-trackable declarative YAML path relative to `<agent_ws>`.
pub const EXECUTIONS_YAML_REL_PATH: &str = ".agent/executions.yaml";

#[derive(Debug, thiserror::Error)]
pub enum ExecutionStoreError {
    #[error("execution store I/O error: {0}")]
    Io(String),
    #[error("execution store SQLite error: {0}")]
    Sql(String),
    #[error("execution store serialization error: {0}")]
    Serde(String),
    #[error("execution {0:?} already exists")]
    AlreadyExists(String),
    #[error("execution {0:?} not found")]
    NotFound(String),
}

/// Complete persisted runtime row combining [`ExecutionSpec`] and mutable runtime state.
#[derive(Clone, Debug, PartialEq)]
pub struct ExecutionRuntimeRow {
    pub spec: ExecutionSpec,
    pub spec_digest: [u8; 32],
    pub runtime_status: ExecutionRuntimeStatus,
    pub pause_reason: Option<ExecutionPauseReason>,
    pub expected_next_fire_at_ms: Option<i64>,
    pub last_fired_at_ms: Option<i64>,
    pub last_duration_ms: Option<u64>,
    pub last_error: Option<String>,
    pub fire_count: u64,
    pub consecutive_failures: u32,
    pub updated_at_ms: i64,
}

/// Action returned by [`ExecutionStateStore::reconcile_misfires`] for one overdue execution.
#[derive(Clone, Debug, PartialEq)]
pub enum MisfireDecision {
    /// Claimed via `BEGIN IMMEDIATE` CAS; caller should dispatch this single coalesced catchup fire.
    CatchUp {
        spec: ExecutionSpec,
        slot_key: String,
        scheduled_at_ms: i64,
        next_fire_at_ms: Option<i64>,
    },
    /// Skipped (either `MisfirePolicy::Skip` or exceeded `max_lateness_ms`); ledger recorded `'misfired'`.
    Skipped {
        spec: ExecutionSpec,
        slot_key: String,
        scheduled_at_ms: i64,
        next_fire_at_ms: Option<i64>,
    },
}

/// Agent summary projection counts (`automation_count`, `service_count`, `running_service_count`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentExecutionCounts {
    pub automation_count: u32,
    pub service_count: u32,
    pub running_service_count: u32,
}

const SCHEMA_DDL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS execution_runtime_state (
    execution_id TEXT PRIMARY KEY CHECK (length(execution_id) BETWEEN 1 AND 128),
    owner_agent_id TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    spec_digest BLOB NOT NULL CHECK (length(spec_digest) = 32),
    runtime_status TEXT NOT NULL CHECK (
        runtime_status IN ('armed','running','paused','completed','failed','degraded')
    ),
    pause_reason TEXT,
    expected_next_fire_at_ms INTEGER,
    last_fired_at_ms INTEGER,
    last_duration_ms INTEGER,
    last_error TEXT,
    fire_count INTEGER NOT NULL DEFAULT 0,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_exec_state_owner
    ON execution_runtime_state(owner_agent_id);
CREATE INDEX IF NOT EXISTS idx_exec_state_next_fire
    ON execution_runtime_state(expected_next_fire_at_ms);

CREATE TABLE IF NOT EXISTS execution_fire_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    execution_id TEXT NOT NULL,
    slot_key TEXT NOT NULL,
    owner_agent_id TEXT NOT NULL,
    trigger_kind TEXT NOT NULL,
    scheduled_at_ms INTEGER NOT NULL,
    fired_at_ms INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('claimed','completed','failed','cancelled','misfired')
    ),
    duration_ms INTEGER,
    error_summary TEXT,
    UNIQUE(execution_id, slot_key)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_fire_ledger_exec_time
    ON execution_fire_ledger(execution_id, fired_at_ms DESC);
"#;

/// Thread-safe SQLite store rooted at `<home>/.runtime/executions.db`.
///
/// Supports lazy initialization (`open_lazy_for_home`) so an idle Home with zero executions does
/// not materialize `.runtime/executions.db` until an execution is actually admitted or loaded.
pub struct ExecutionStateStore {
    db_path: PathBuf,
    conn: Mutex<Option<Connection>>,
}

impl ExecutionStateStore {
    /// Open `<home>/.runtime/executions.db` immediately, initializing the schema.
    pub fn open_for_home(home_root: &Path) -> Result<Self, ExecutionStoreError> {
        let runtime_dir = home_root.join(".runtime");
        ensure_non_symlink_dir(&runtime_dir)?;
        let db_path = runtime_dir.join("executions.db");
        let conn = open_and_init_connection(&db_path)?;
        Ok(Self {
            db_path,
            conn: Mutex::new(Some(conn)),
        })
    }

    /// Construct a store pointing at `<home>/.runtime/executions.db` that opens existing DBs
    /// immediately and otherwise defers creating `executions.db` on disk until the first write.
    pub fn open_lazy_for_home(home_root: &Path) -> Result<Self, ExecutionStoreError> {
        let db_path = home_root.join(EXECUTIONS_DB_REL_PATH);
        let conn = if db_path.exists() {
            Some(open_and_init_connection(&db_path)?)
        } else {
            None
        };
        Ok(Self {
            db_path,
            conn: Mutex::new(conn),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn with_write_conn<T, F>(&self, f: F) -> Result<T, ExecutionStoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, ExecutionStoreError>,
    {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            if let Some(parent) = self.db_path.parent() {
                ensure_non_symlink_dir(parent)?;
            }
            *guard = Some(open_and_init_connection(&self.db_path)?);
        }
        f(guard.as_mut().expect("initialized above"))
    }

    fn with_read_conn<T, F>(&self, default_when_absent: T, f: F) -> Result<T, ExecutionStoreError>
    where
        F: FnOnce(&Connection) -> Result<T, ExecutionStoreError>,
    {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            if self.db_path.exists() {
                *guard = Some(open_and_init_connection(&self.db_path)?);
            } else {
                return Ok(default_when_absent);
            }
        }
        f(guard.as_ref().expect("initialized"))
    }

    /// Insert or update an execution spec and its runtime status/schedule.
    pub fn upsert_execution(
        &self,
        spec: &ExecutionSpec,
        status: ExecutionRuntimeStatus,
        pause_reason: Option<ExecutionPauseReason>,
        expected_next_fire_at_ms: Option<i64>,
        now_ms: i64,
        fail_if_exists: bool,
    ) -> Result<ExecutionRuntimeRow, ExecutionStoreError> {
        let spec_json =
            serde_json::to_string(spec).map_err(|e| ExecutionStoreError::Serde(e.to_string()))?;
        let digest = spec.spec_digest();

        self.with_write_conn(|conn| {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            let res = (|| {
                let existing: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM execution_runtime_state WHERE execution_id = ?1",
                        params![spec.id.as_str()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;

                if fail_if_exists && existing.is_some() {
                    return Err(ExecutionStoreError::AlreadyExists(spec.id.0.clone()));
                }

                conn.execute(
                    "INSERT INTO execution_runtime_state (
                        execution_id, owner_agent_id, spec_json, spec_digest,
                        runtime_status, pause_reason, expected_next_fire_at_ms, updated_at_ms
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                    ON CONFLICT(execution_id) DO UPDATE SET
                        owner_agent_id = excluded.owner_agent_id,
                        spec_json = excluded.spec_json,
                        spec_digest = excluded.spec_digest,
                        runtime_status = excluded.runtime_status,
                        pause_reason = excluded.pause_reason,
                        expected_next_fire_at_ms = excluded.expected_next_fire_at_ms,
                        updated_at_ms = excluded.updated_at_ms",
                    params![
                        spec.id.as_str(),
                        spec.owner_agent_id,
                        spec_json,
                        digest.as_slice(),
                        status.as_str(),
                        pause_reason.map(|r| r.as_str()),
                        expected_next_fire_at_ms,
                        now_ms,
                    ],
                )
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;

                read_row_tx(conn, spec.id.as_str())?
                    .ok_or_else(|| ExecutionStoreError::NotFound(spec.id.0.clone()))
            })();

            match res {
                Ok(row) => {
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                    Ok(row)
                }
                Err(err) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    Err(err)
                }
            }
        })
    }

    /// Update runtime status (and optional pause reason / next fire slot / error) for `execution_id`.
    pub fn update_status(
        &self,
        execution_id: &str,
        status: ExecutionRuntimeStatus,
        pause_reason: Option<ExecutionPauseReason>,
        expected_next_fire_at_ms: Option<Option<i64>>,
        last_error: Option<Option<&str>>,
        now_ms: i64,
    ) -> Result<ExecutionRuntimeRow, ExecutionStoreError> {
        self.with_write_conn(|conn| {
            let current = read_row_tx(conn, execution_id)?
                .ok_or_else(|| ExecutionStoreError::NotFound(execution_id.to_owned()))?;
            let next_fire = expected_next_fire_at_ms.unwrap_or(current.expected_next_fire_at_ms);
            let next_err: Option<String> = match last_error {
                Some(opt) => opt.map(str::to_owned),
                None => current.last_error.clone(),
            };
            conn.execute(
                "UPDATE execution_runtime_state
                 SET runtime_status = ?1,
                     pause_reason = ?2,
                     expected_next_fire_at_ms = ?3,
                     last_error = ?4,
                     updated_at_ms = ?5
                 WHERE execution_id = ?6",
                params![
                    status.as_str(),
                    pause_reason.map(|r| r.as_str()),
                    next_fire,
                    next_err,
                    now_ms,
                    execution_id,
                ],
            )
            .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            read_row_tx(conn, execution_id)?
                .ok_or_else(|| ExecutionStoreError::NotFound(execution_id.to_owned()))
        })
    }

    /// Delete an execution and its fire ledger rows. Returns `true` if a row existed.
    pub fn delete_execution(&self, execution_id: &str) -> Result<bool, ExecutionStoreError> {
        self.with_read_conn(false, |_| Ok(true)).and_then(|exists| {
            if !exists {
                return Ok(false);
            }
            self.with_write_conn(|conn| {
                conn.execute_batch("BEGIN IMMEDIATE;")
                    .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                let _ = conn.execute(
                    "DELETE FROM execution_fire_ledger WHERE execution_id = ?1",
                    params![execution_id],
                );
                let deleted = conn
                    .execute(
                        "DELETE FROM execution_runtime_state WHERE execution_id = ?1",
                        params![execution_id],
                    )
                    .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                conn.execute_batch("COMMIT;")
                    .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                Ok(deleted > 0)
            })
        })
    }

    /// Delete all executions owned by `owner_agent_id`, returning their `ExecutionId`s.
    pub fn delete_all_for_agent(
        &self,
        owner_agent_id: &str,
    ) -> Result<Vec<ExecutionId>, ExecutionStoreError> {
        let rows = self.list_for_agent(owner_agent_id)?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<ExecutionId> = rows.into_iter().map(|r| r.spec.id).collect();
        self.with_write_conn(|conn| {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            let _ = conn.execute(
                "DELETE FROM execution_fire_ledger WHERE owner_agent_id = ?1",
                params![owner_agent_id],
            );
            let _ = conn.execute(
                "DELETE FROM execution_runtime_state WHERE owner_agent_id = ?1",
                params![owner_agent_id],
            );
            conn.execute_batch("COMMIT;")
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            Ok(ids)
        })
    }

    pub fn get_execution(
        &self,
        execution_id: &str,
    ) -> Result<Option<ExecutionRuntimeRow>, ExecutionStoreError> {
        self.with_read_conn(None, |conn| read_row_tx(conn, execution_id))
    }

    pub fn list_all(&self) -> Result<Vec<ExecutionRuntimeRow>, ExecutionStoreError> {
        self.with_read_conn(Vec::new(), |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT spec_json, spec_digest, runtime_status, pause_reason,
                            expected_next_fire_at_ms, last_fired_at_ms, last_duration_ms,
                            last_error, fire_count, consecutive_failures, updated_at_ms
                     FROM execution_runtime_state
                     ORDER BY owner_agent_id ASC, execution_id ASC",
                )
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            collect_rows(&mut stmt, [])
        })
    }

    pub fn list_for_agent(
        &self,
        owner_agent_id: &str,
    ) -> Result<Vec<ExecutionRuntimeRow>, ExecutionStoreError> {
        self.with_read_conn(Vec::new(), |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT spec_json, spec_digest, runtime_status, pause_reason,
                            expected_next_fire_at_ms, last_fired_at_ms, last_duration_ms,
                            last_error, fire_count, consecutive_failures, updated_at_ms
                     FROM execution_runtime_state
                     WHERE owner_agent_id = ?1
                     ORDER BY execution_id ASC",
                )
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            collect_rows(&mut stmt, params![owner_agent_id])
        })
    }

    /// Compute live `(automation_count, service_count, running_service_count)` for `owner_agent_id`
    /// (also matching aliases provided in `agent_keys`).
    pub fn counts_for_agent_keys(
        &self,
        agent_keys: &[&str],
    ) -> Result<AgentExecutionCounts, ExecutionStoreError> {
        let all = self.list_all()?;
        let mut counts = AgentExecutionCounts::default();
        for row in all {
            if !agent_keys.contains(&row.spec.owner_agent_id.as_str()) {
                continue;
            }
            match row.spec.lifecycle {
                Lifecycle::OneShot { .. } => {
                    counts.automation_count = counts.automation_count.saturating_add(1);
                }
                Lifecycle::Persistent { .. } => {
                    counts.service_count = counts.service_count.saturating_add(1);
                    if row.runtime_status == ExecutionRuntimeStatus::Running {
                        counts.running_service_count =
                            counts.running_service_count.saturating_add(1);
                    }
                }
            }
        }
        Ok(counts)
    }

    /// Return the union of `spec.sensitive_params` grouped by `owner_agent_id` across all stored
    /// executions (Phase 2 C218/C219 redaction continuity with zero `OBSERVATION_SCHEMA_FINGERPRINT` churn).
    pub fn sensitive_params_by_owner(
        &self,
    ) -> Result<HashMap<String, HashSet<String>>, ExecutionStoreError> {
        let rows = self.list_all()?;
        let mut out: HashMap<String, HashSet<String>> = HashMap::new();
        for row in rows {
            if !row.spec.sensitive_params.is_empty() {
                out.entry(row.spec.owner_agent_id)
                    .or_default()
                    .extend(row.spec.sensitive_params);
            }
        }
        Ok(out)
    }

    /// Atomically claim a `(execution_id, slot_key)` fire slot inside a SQLite `BEGIN IMMEDIATE`
    /// transaction. When `cas_expected_next_fire` is `Some(expected)`, also performs a compare-and-swap
    /// update on `execution_runtime_state.expected_next_fire_at_ms` -> `new_next_fire_at_ms`.
    ///
    /// Returns `Ok(true)` iff this caller won the slot; `Ok(false)` if another pass already claimed it.
    pub fn claim_fire_slot_cas(
        &self,
        execution_id: &str,
        slot_key: &str,
        owner_agent_id: &str,
        trigger_kind: &str,
        scheduled_at_ms: i64,
        fired_at_ms: i64,
        cas_expected_next_fire: Option<(Option<i64>, Option<i64>)>,
    ) -> Result<bool, ExecutionStoreError> {
        self.with_write_conn(|conn| {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            let res = (|| -> Result<bool, ExecutionStoreError> {
                let inserted = conn
                    .execute(
                        "INSERT OR IGNORE INTO execution_fire_ledger (
                            execution_id, slot_key, owner_agent_id, trigger_kind,
                            scheduled_at_ms, fired_at_ms, status
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'claimed')",
                        params![
                            execution_id,
                            slot_key,
                            owner_agent_id,
                            trigger_kind,
                            scheduled_at_ms,
                            fired_at_ms,
                        ],
                    )
                    .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;

                if inserted == 0 {
                    return Ok(false);
                }

                if let Some((expected_prev, next_slot)) = cas_expected_next_fire {
                    let updated = conn
                        .execute(
                            "UPDATE execution_runtime_state
                             SET expected_next_fire_at_ms = ?1,
                                 last_fired_at_ms = ?2,
                                 updated_at_ms = ?2
                             WHERE execution_id = ?3
                               AND expected_next_fire_at_ms IS ?4",
                            params![next_slot, fired_at_ms, execution_id, expected_prev],
                        )
                        .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                    if updated == 0 {
                        // CAS lost — roll back the ledger insert too.
                        return Err(ExecutionStoreError::AlreadyExists(format!(
                            "cas-lost:{execution_id}:{slot_key}"
                        )));
                    }
                } else {
                    let _ = conn.execute(
                        "UPDATE execution_runtime_state
                         SET last_fired_at_ms = ?1, updated_at_ms = ?1
                         WHERE execution_id = ?2",
                        params![fired_at_ms, execution_id],
                    );
                }

                Ok(true)
            })();

            match res {
                Ok(claimed) => {
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                    Ok(claimed)
                }
                Err(ExecutionStoreError::AlreadyExists(_)) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    Ok(false)
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    Err(e)
                }
            }
        })
    }

    /// Record terminal completion of a previously claimed `(execution_id, slot_key)` firing.
    pub fn finish_fire_slot(
        &self,
        execution_id: &str,
        slot_key: &str,
        outcome_status: &str, // "completed" | "failed" | "cancelled"
        next_runtime_status: Option<ExecutionRuntimeStatus>,
        duration_ms: u64,
        error_summary: Option<&str>,
        now_ms: i64,
    ) -> Result<(), ExecutionStoreError> {
        self.with_write_conn(|conn| {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            let _ = conn.execute(
                "UPDATE execution_fire_ledger
                 SET status = ?1, duration_ms = ?2, error_summary = ?3
                 WHERE execution_id = ?4 AND slot_key = ?5",
                params![
                    outcome_status,
                    duration_ms as i64,
                    error_summary,
                    execution_id,
                    slot_key
                ],
            );

            let failed = outcome_status == "failed";
            if let Some(rt_status) = next_runtime_status {
                let _ = conn.execute(
                    "UPDATE execution_runtime_state
                     SET runtime_status = ?1,
                         last_duration_ms = ?2,
                         last_error = ?3,
                         fire_count = fire_count + 1,
                         consecutive_failures = CASE WHEN ?4 THEN consecutive_failures + 1 ELSE 0 END,
                         updated_at_ms = ?5
                     WHERE execution_id = ?6",
                    params![
                        rt_status.as_str(),
                        duration_ms as i64,
                        error_summary,
                        failed,
                        now_ms,
                        execution_id,
                    ],
                );
            } else {
                let _ = conn.execute(
                    "UPDATE execution_runtime_state
                     SET last_duration_ms = ?1,
                         last_error = ?2,
                         fire_count = fire_count + 1,
                         consecutive_failures = CASE WHEN ?3 THEN consecutive_failures + 1 ELSE 0 END,
                         updated_at_ms = ?4
                     WHERE execution_id = ?5",
                    params![
                        duration_ms as i64,
                        error_summary,
                        failed,
                        now_ms,
                        execution_id,
                    ],
                );
            }
            conn.execute_batch("COMMIT;")
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            Ok(())
        })
    }

    /// List recent fire ledger records for `execution_id` (newest first).
    pub fn list_fire_records(
        &self,
        execution_id: &str,
        limit: usize,
    ) -> Result<Vec<ExecutionFireRecord>, ExecutionStoreError> {
        let cap = limit.clamp(1, 500) as i64;
        self.with_read_conn(Vec::new(), |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT execution_id, slot_key, owner_agent_id, trigger_kind,
                            scheduled_at_ms, fired_at_ms, status, duration_ms, error_summary
                     FROM execution_fire_ledger
                     WHERE execution_id = ?1
                     ORDER BY fired_at_ms DESC, id DESC
                     LIMIT ?2",
                )
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            let iter = stmt
                .query_map(params![execution_id, cap], |r| {
                    let exec_id: String = r.get(0)?;
                    let dur: Option<i64> = r.get(7)?;
                    Ok(ExecutionFireRecord {
                        execution_id: ExecutionId::new(exec_id),
                        slot_key: r.get(1)?,
                        owner_agent_id: r.get(2)?,
                        trigger_kind: r.get(3)?,
                        scheduled_at_ms: r.get(4)?,
                        fired_at_ms: r.get(5)?,
                        status: r.get(6)?,
                        duration_ms: dur.map(|d| d.max(0) as u64),
                        error_summary: r.get(8)?,
                    })
                })
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            let mut out = Vec::new();
            for item in iter {
                out.push(item.map_err(|e| ExecutionStoreError::Sql(e.to_string()))?);
            }
            Ok(out)
        })
    }

    /// Count fires of `execution_id` since `since_ms` (for `max_fires_per_hour` rate circuit-breaker).
    pub fn count_fires_since(
        &self,
        execution_id: &str,
        since_ms: i64,
    ) -> Result<u32, ExecutionStoreError> {
        self.with_read_conn(0, |conn| {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM execution_fire_ledger
                     WHERE execution_id = ?1 AND fired_at_ms >= ?2 AND status != 'misfired'",
                    params![execution_id, since_ms],
                    |r| r.get(0),
                )
                .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
            Ok(count.max(0) as u32)
        })
    }

    /// Scan overdue `armed` time-scheduled executions at boot or after a wall-clock sleep jump,
    /// coalescing multiple missed intervals into **at most 1 catchup slot** per execution via
    /// SQLite `BEGIN IMMEDIATE` CAS on `UNIQUE(execution_id, slot_key)`.
    pub fn reconcile_misfires(
        &self,
        now_ms: i64,
    ) -> Result<Vec<MisfireDecision>, ExecutionStoreError> {
        let candidates: Vec<ExecutionRuntimeRow> = self
            .list_all()?
            .into_iter()
            .filter(|r| {
                r.spec.enabled
                    && r.runtime_status == ExecutionRuntimeStatus::Armed
                    && r.expected_next_fire_at_ms
                        .is_some_and(|scheduled| scheduled <= now_ms)
            })
            .collect();

        let mut decisions = Vec::new();
        for row in candidates {
            let Some(scheduled_ms) = row.expected_next_fire_at_ms else {
                continue;
            };
            let (misfire_policy, next_future_slot_ms, is_one_shot_time) =
                advance_overdue_time_trigger(&row.spec.trigger, scheduled_ms, now_ms);
            let max_lateness = row
                .spec
                .limits
                .as_ref()
                .and_then(|l| l.max_lateness_ms)
                .unwrap_or(DEFAULT_MAX_LATENESS_MS) as i64;
            let lateness_ms = now_ms.saturating_sub(scheduled_ms);
            let should_skip = misfire_policy == MisfirePolicy::Skip || lateness_ms > max_lateness;
            let slot_key = format!("slot:{scheduled_ms}");

            if should_skip {
                let claimed = self.with_write_conn(|conn| {
                    conn.execute_batch("BEGIN IMMEDIATE;")
                        .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                    let ins = conn
                        .execute(
                            "INSERT OR IGNORE INTO execution_fire_ledger (
                                execution_id, slot_key, owner_agent_id, trigger_kind,
                                scheduled_at_ms, fired_at_ms, status, error_summary
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'misfired', 'skipped_misfire_window')",
                            params![
                                row.spec.id.as_str(),
                                slot_key,
                                row.spec.owner_agent_id,
                                row.spec.trigger.kind_label(),
                                scheduled_ms,
                                now_ms,
                            ],
                        )
                        .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                    if ins == 0 {
                        conn.execute_batch("COMMIT;")
                            .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                        return Ok(false);
                    }
                    let new_status = if is_one_shot_time && next_future_slot_ms.is_none() {
                        ExecutionRuntimeStatus::Completed.as_str()
                    } else {
                        ExecutionRuntimeStatus::Armed.as_str()
                    };
                    let upd = conn
                        .execute(
                            "UPDATE execution_runtime_state
                             SET expected_next_fire_at_ms = ?1,
                                 runtime_status = ?2,
                                 updated_at_ms = ?3
                             WHERE execution_id = ?4
                               AND expected_next_fire_at_ms IS ?5",
                            params![
                                next_future_slot_ms,
                                new_status,
                                now_ms,
                                row.spec.id.as_str(),
                                Some(scheduled_ms),
                            ],
                        )
                        .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                    if upd == 0 {
                        let _ = conn.execute_batch("ROLLBACK;");
                        return Ok(false);
                    }
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
                    Ok(true)
                })?;

                if claimed {
                    decisions.push(MisfireDecision::Skipped {
                        spec: row.spec,
                        slot_key,
                        scheduled_at_ms: scheduled_ms,
                        next_fire_at_ms: next_future_slot_ms,
                    });
                }
            } else {
                let claimed = self.claim_fire_slot_cas(
                    row.spec.id.as_str(),
                    &slot_key,
                    &row.spec.owner_agent_id,
                    row.spec.trigger.kind_label(),
                    scheduled_ms,
                    now_ms,
                    Some((Some(scheduled_ms), next_future_slot_ms)),
                )?;
                if claimed {
                    decisions.push(MisfireDecision::CatchUp {
                        spec: row.spec,
                        slot_key,
                        scheduled_at_ms: scheduled_ms,
                        next_fire_at_ms: next_future_slot_ms,
                    });
                }
            }
        }
        Ok(decisions)
    }
}

fn advance_overdue_time_trigger(
    trigger: &Trigger,
    scheduled_ms: i64,
    now_ms: i64,
) -> (MisfirePolicy, Option<i64>, bool) {
    match trigger {
        Trigger::Time(TimeTrigger::At { misfire, .. }) => (*misfire, None, true),
        Trigger::Time(TimeTrigger::Delay { .. }) => (MisfirePolicy::CatchUpOnce, None, true),
        Trigger::Time(TimeTrigger::Interval {
            every_ms, misfire, ..
        }) => {
            let step = (*every_ms).max(1) as i64;
            let elapsed = now_ms.saturating_sub(scheduled_ms);
            let jumps = (elapsed / step) + 1;
            let next_future = scheduled_ms.saturating_add(jumps.saturating_mul(step));
            (*misfire, Some(next_future), false)
        }
        Trigger::Time(TimeTrigger::Cron {
            expr,
            timezone,
            misfire,
            ..
        }) => {
            let next_future = ParsedCron::parse(expr, timezone)
                .ok()
                .and_then(|c| c.next_fire_after_ms(now_ms));
            (*misfire, next_future, false)
        }
        Trigger::AnyOf { triggers } => {
            let mut policy = MisfirePolicy::CatchUpOnce;
            let mut earliest_future: Option<i64> = None;
            let mut all_oneshot = true;
            for child in triggers {
                let (p, nf, oneshot) = advance_overdue_time_trigger(child, scheduled_ms, now_ms);
                if p == MisfirePolicy::Skip {
                    policy = MisfirePolicy::Skip;
                }
                if !oneshot {
                    all_oneshot = false;
                }
                if let Some(t) = nf {
                    earliest_future = Some(match earliest_future {
                        Some(cur) => cur.min(t),
                        None => t,
                    });
                }
            }
            (policy, earliest_future, all_oneshot)
        }
        _ => (MisfirePolicy::CatchUpOnce, None, true),
    }
}

fn open_and_init_connection(db_path: &Path) -> Result<Connection, ExecutionStoreError> {
    if let Ok(meta) = std::fs::symlink_metadata(db_path) {
        if meta.file_type().is_symlink() {
            return Err(ExecutionStoreError::Io(format!(
                "refusing symlinked execution database {}",
                db_path.display()
            )));
        }
    }
    let conn = Connection::open(db_path).map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
    }
    conn.execute_batch(SCHEMA_DDL)
        .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
    Ok(conn)
}

fn ensure_non_symlink_dir(dir: &Path) -> Result<(), ExecutionStoreError> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(ExecutionStoreError::Io(format!(
                "refusing symlinked directory {}",
                dir.display()
            )));
        }
    } else {
        std::fs::create_dir_all(dir).map_err(|e| ExecutionStoreError::Io(e.to_string()))?;
    }
    Ok(())
}

fn parse_pause_reason(s: Option<String>) -> Option<ExecutionPauseReason> {
    match s.as_deref()? {
        "operator" => Some(ExecutionPauseReason::Operator),
        "disabled" => Some(ExecutionPauseReason::Disabled),
        "circuit_tripped" | "circuit-tripped" => Some(ExecutionPauseReason::CircuitTripped),
        "device_fenced" | "device-fenced" => Some(ExecutionPauseReason::DeviceFenced),
        _ => None,
    }
}

fn read_row_tx(
    conn: &Connection,
    execution_id: &str,
) -> Result<Option<ExecutionRuntimeRow>, ExecutionStoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT spec_json, spec_digest, runtime_status, pause_reason,
                    expected_next_fire_at_ms, last_fired_at_ms, last_duration_ms,
                    last_error, fire_count, consecutive_failures, updated_at_ms
             FROM execution_runtime_state
             WHERE execution_id = ?1",
        )
        .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
    let mut rows = collect_rows(&mut stmt, params![execution_id])?;
    Ok(rows.pop())
}

fn collect_rows<P: rusqlite::Params>(
    stmt: &mut rusqlite::Statement<'_>,
    params: P,
) -> Result<Vec<ExecutionRuntimeRow>, ExecutionStoreError> {
    let iter = stmt
        .query_map(params, |r| {
            let spec_json: String = r.get(0)?;
            let digest_vec: Vec<u8> = r.get(1)?;
            let status_str: String = r.get(2)?;
            let pause_str: Option<String> = r.get(3)?;
            let next_fire: Option<i64> = r.get(4)?;
            let last_fired: Option<i64> = r.get(5)?;
            let last_dur: Option<i64> = r.get(6)?;
            let last_err: Option<String> = r.get(7)?;
            let fire_count: i64 = r.get(8)?;
            let consec_fail: i64 = r.get(9)?;
            let updated_at: i64 = r.get(10)?;
            Ok((
                spec_json,
                digest_vec,
                status_str,
                pause_str,
                next_fire,
                last_fired,
                last_dur,
                last_err,
                fire_count,
                consec_fail,
                updated_at,
            ))
        })
        .map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;

    let mut out = Vec::new();
    for item in iter {
        let (
            spec_json,
            digest_vec,
            status_str,
            pause_str,
            next_fire,
            last_fired,
            last_dur,
            last_err,
            fire_count,
            consec_fail,
            updated_at,
        ) = item.map_err(|e| ExecutionStoreError::Sql(e.to_string()))?;
        let spec: ExecutionSpec = serde_json::from_str(&spec_json)
            .map_err(|e| ExecutionStoreError::Serde(e.to_string()))?;
        let mut spec_digest = [0u8; 32];
        if digest_vec.len() == 32 {
            spec_digest.copy_from_slice(&digest_vec);
        }
        let runtime_status = ExecutionRuntimeStatus::from_db_str(&status_str)
            .unwrap_or(ExecutionRuntimeStatus::Degraded);
        out.push(ExecutionRuntimeRow {
            spec,
            spec_digest,
            runtime_status,
            pause_reason: parse_pause_reason(pause_str),
            expected_next_fire_at_ms: next_fire,
            last_fired_at_ms: last_fired,
            last_duration_ms: last_dur.map(|d| d.max(0) as u64),
            last_error: last_err,
            fire_count: fire_count.max(0) as u64,
            consecutive_failures: consec_fail.max(0) as u32,
            updated_at_ms: updated_at,
        });
    }
    Ok(out)
}

// ── Declarative `<agent_ws>/.agent/executions.yaml` Atomic Read / Write ───────

/// Read `<agent_ws>/.agent/executions.yaml` (returning an empty document if absent) and merge any
/// fallback `owner_device_id` declared in `<agent_ws>/.agent/config.yaml`.
pub fn read_agent_executions_yaml(
    agent_workspace: &Path,
) -> Result<ExecutionsDocument, ExecutionStoreError> {
    let agent_dir = agent_workspace.join(".agent");
    let yaml_path = agent_dir.join("executions.yaml");
    let config_owner_device = read_workspace_owner_device_id(agent_workspace);

    if !yaml_path.exists() {
        return Ok(ExecutionsDocument {
            owner_device_id: config_owner_device,
            executions: Vec::new(),
        });
    }
    let meta = std::fs::symlink_metadata(&yaml_path)
        .map_err(|e| ExecutionStoreError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(ExecutionStoreError::Io(format!(
            "refusing symlinked {}",
            yaml_path.display()
        )));
    }
    let raw =
        std::fs::read_to_string(&yaml_path).map_err(|e| ExecutionStoreError::Io(e.to_string()))?;
    if raw.trim().is_empty() {
        return Ok(ExecutionsDocument {
            owner_device_id: config_owner_device,
            executions: Vec::new(),
        });
    }

    // Accept either `ExecutionsDocument` mapping OR a bare `[ExecutionSpec]` sequence.
    let mut doc = if raw.trim_start().starts_with('-') || raw.trim_start().starts_with('[') {
        let list: Vec<ExecutionSpec> =
            serde_yml::from_str(&raw).map_err(|e| ExecutionStoreError::Serde(e.to_string()))?;
        ExecutionsDocument {
            owner_device_id: None,
            executions: list,
        }
    } else {
        serde_yml::from_str::<ExecutionsDocument>(&raw)
            .map_err(|e| ExecutionStoreError::Serde(e.to_string()))?
    };

    if doc.owner_device_id.is_none() {
        doc.owner_device_id = config_owner_device;
    }
    Ok(doc)
}

/// Read optional `owner-device-id` / `owner_device_id` from `<agent_ws>/.agent/config.yaml`.
pub fn read_workspace_owner_device_id(agent_workspace: &Path) -> Option<String> {
    let cfg_path = agent_workspace.join(".agent/config.yaml");
    let meta = std::fs::symlink_metadata(&cfg_path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    let text = std::fs::read_to_string(&cfg_path).ok()?;
    let val: serde_yml::Value = serde_yml::from_str(&text).ok()?;
    let map = val.as_mapping()?;
    for key in ["owner_device_id", "owner-device-id"] {
        if let Some(s) = map
            .get(serde_yml::Value::String(key.to_owned()))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_owned());
        }
    }
    None
}

/// Atomically persist `<agent_ws>/.agent/executions.yaml` (temp file in `.agent/` + `sync_all` +
/// atomic POSIX `rename`), deterministic sorted order by `ExecutionSpec.id`.
pub fn write_agent_executions_yaml(
    agent_workspace: &Path,
    doc: &ExecutionsDocument,
) -> Result<(), ExecutionStoreError> {
    let agent_dir = agent_workspace.join(".agent");
    ensure_non_symlink_dir(&agent_dir)?;
    let yaml_path = agent_dir.join("executions.yaml");
    if let Ok(meta) = std::fs::symlink_metadata(&yaml_path) {
        if meta.file_type().is_symlink() {
            return Err(ExecutionStoreError::Io(format!(
                "refusing to overwrite symlinked {}",
                yaml_path.display()
            )));
        }
    }

    let mut normalized = doc.clone();
    normalized.executions.sort_by(|a, b| a.id.0.cmp(&b.id.0));
    let rendered =
        serde_yml::to_string(&normalized).map_err(|e| ExecutionStoreError::Serde(e.to_string()))?;

    let tmp_path = agent_dir.join(format!(
        ".executions.yaml.tmp.{}",
        uuid::Uuid::new_v4().simple()
    ));
    let write_res = (|| -> Result<(), ExecutionStoreError> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| ExecutionStoreError::Io(e.to_string()))?;
        f.write_all(rendered.as_bytes())
            .map_err(|e| ExecutionStoreError::Io(e.to_string()))?;
        f.sync_all()
            .map_err(|e| ExecutionStoreError::Io(e.to_string()))?;
        drop(f);
        std::fs::rename(&tmp_path, &yaml_path)
            .map_err(|e| ExecutionStoreError::Io(e.to_string()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use advance_shared_types::execution::{
        BehaviorSessionMode, Environment, Lifecycle, Target, TimeTrigger, Trigger,
    };

    fn sample_interval_spec(id: &str, every_ms: u64, misfire: MisfirePolicy) -> ExecutionSpec {
        ExecutionSpec {
            id: ExecutionId::new(id),
            owner_agent_id: "root".into(),
            display_name: Some("Sample".into()),
            enabled: true,
            trigger: Trigger::Time(TimeTrigger::Interval {
                every_ms,
                misfire,
                jitter_ratio: None,
            }),
            target: Target::Behavior {
                prompt: "Ping".into(),
                session_mode: BehaviorSessionMode::Main,
            },
            lifecycle: Lifecycle::OneShot {
                timeout_ms: None,
                retry: None,
            },
            environment: Environment::Native,
            capabilities: Vec::new(),
            requested_grants: Vec::new(),
            sensitive_params: vec!["secret_token".into()],
            limits: None,
            owner_device_id: None,
        }
    }

    #[test]
    fn runtime_db_path_is_strictly_under_dot_runtime_and_cas_coalesces_sleep() {
        let home = tempfile::tempdir().unwrap();
        let store = ExecutionStateStore::open_lazy_for_home(home.path()).unwrap();
        assert_eq!(store.db_path(), home.path().join(".runtime/executions.db"));
        // Lazy store does not materialize `.runtime/executions.db` while empty!
        assert!(!store.db_path().exists());
        assert!(store.list_all().unwrap().is_empty());
        assert!(!store.db_path().exists());

        // First admission creates `<home>/.runtime/executions.db`.
        let spec = sample_interval_spec("heartbeat", 60_000, MisfirePolicy::CatchUpOnce);
        let t0 = 1_700_000_000_000i64;
        store
            .upsert_execution(
                &spec,
                ExecutionRuntimeStatus::Armed,
                None,
                Some(t0 + 60_000),
                t0,
                true,
            )
            .unwrap();
        assert!(home.path().join(".runtime/executions.db").exists());
        assert!(!home.path().join(".state").join("executions.db").exists());

        // Simulate laptop sleeping 8 hours (480 missed 1-minute slots).
        let wake_ms = t0 + 8 * 3_600_000 + 15_000;
        let decisions = store.reconcile_misfires(wake_ms).unwrap();
        assert_eq!(
            decisions.len(),
            1,
            "480 missed slots coalesce to 1 catchup fire"
        );
        match &decisions[0] {
            MisfireDecision::CatchUp {
                slot_key,
                next_fire_at_ms,
                ..
            } => {
                assert_eq!(slot_key, &format!("slot:{}", t0 + 60_000));
                assert!(next_fire_at_ms.unwrap() > wake_ms);
            }
            other => panic!("expected CatchUp, got {other:?}"),
        }

        // Second concurrent reconcile_misfires at the exact same instant claims ZERO slots (CAS idempotency!).
        let second = store.reconcile_misfires(wake_ms).unwrap();
        assert!(second.is_empty());

        // Verify YAML atomic roundtrip.
        let doc = ExecutionsDocument {
            owner_device_id: Some("mac-studio-01".into()),
            executions: vec![spec.clone()],
        };
        write_agent_executions_yaml(home.path(), &doc).unwrap();
        assert!(home.path().join(".agent/executions.yaml").exists());
        let loaded = read_agent_executions_yaml(home.path()).unwrap();
        assert_eq!(loaded, doc);

        // Verify sensitive_params union and counts.
        let counts = store.counts_for_agent_keys(&["root"]).unwrap();
        assert_eq!(counts.automation_count, 1);
        assert_eq!(counts.service_count, 0);
        let sp = store.sensitive_params_by_owner().unwrap();
        assert!(sp["root"].contains("secret_token"));
    }
}
