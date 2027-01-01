//! Host-Managed Unified Entity Signal Index (`<home>/.runtime/vault_signals.db`).
//!
//! Replaces synchronous `N`-pack callback fan-out bridges with a single host-managed SQLite WAL +
//! FTS5 causal signal table:
//! - Every pack archive write (`archive__upsert` or `signals__upsert`) automatically mirrors a
//!   normalized signal summary + its canonical `entity_keys` (such as `"us:NVDA"`,
//!   `"cik:0001045810"`, `"crypto:SOL"`, `"repo:owner/name"`) into `vault_signals.db`.
//! - Any pack or Agent querying correlated cross-pack context executes one sub-millisecond read
//!   against `vault_signals.db` (`WHERE pack_name != ?exclude`), automatically discovering signals
//!   from every installed official or third-party Marketplace `.pack` with zero inter-pack code
//!   coupling.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

const SIGNALS_DB_FILENAME: &str = "vault_signals.db";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexedVaultSignal {
    pub pack_name: String,
    pub item_id: String,
    pub source_key: String,
    pub title: String,
    pub summary: String,
    pub signal_score: u8,
    pub published_at: Option<String>,
    #[serde(default)]
    pub entity_keys: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedSignalHit {
    pub pack: String,
    pub item_id: String,
    pub title: String,
    pub published_at: String,
    pub summary: String,
    pub signal_score: u8,
}

pub struct UnifiedVaultSignalIndex {
    db_path: PathBuf,
}

impl UnifiedVaultSignalIndex {
    pub fn open(home: &Path) -> Result<Self, String> {
        let runtime_dir = home.join(".runtime");
        fs::create_dir_all(&runtime_dir)
            .map_err(|e| format!("create .runtime for vault_signals.db: {e}"))?;
        let db_path = runtime_dir.join(SIGNALS_DB_FILENAME);
        let idx = Self { db_path };
        idx.init_schema()?;
        Ok(idx)
    }

    fn connect(&self) -> Result<Connection, String> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| format!("open {}: {e}", self.db_path.display()))?;
        let _ = conn.busy_timeout(Duration::from_millis(2_500));
        let _ = conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
        Ok(conn)
    }

    fn init_schema(&self) -> Result<(), String> {
        let conn = self.connect()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_signals (
                signal_uid TEXT PRIMARY KEY,
                pack_name TEXT NOT NULL,
                item_id TEXT NOT NULL,
                source_key TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                signal_score INTEGER NOT NULL DEFAULT 3,
                published_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_vault_signals_pack_time
                ON vault_signals(pack_name, updated_at DESC);
            CREATE TABLE IF NOT EXISTS vault_signal_entities (
                signal_uid TEXT NOT NULL,
                entity_key TEXT NOT NULL,
                PRIMARY KEY (signal_uid, entity_key)
            );
            CREATE INDEX IF NOT EXISTS idx_vault_signal_entity_lookup
                ON vault_signal_entities(entity_key, signal_uid);
            CREATE VIRTUAL TABLE IF NOT EXISTS vault_signals_fts USING fts5(
                signal_uid UNINDEXED,
                title,
                source_key,
                summary
            );",
        )
        .map_err(|e| format!("init vault_signals.db schema: {e}"))
    }

    pub fn upsert_signal(&self, sig: &IndexedVaultSignal) -> Result<(), String> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin signal tx: {e}"))?;
        let uid = format!("{}:{}", sig.pack_name, sig.item_id);
        let now = Utc::now().to_rfc3339();
        let pub_at = sig
            .published_at
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&now)
            .to_string();

        tx.execute(
            "INSERT INTO vault_signals (
                signal_uid, pack_name, item_id, source_key, title, summary,
                signal_score, published_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(signal_uid) DO UPDATE SET
                source_key = excluded.source_key,
                title = excluded.title,
                summary = excluded.summary,
                signal_score = excluded.signal_score,
                published_at = excluded.published_at,
                updated_at = excluded.updated_at",
            params![
                uid,
                sig.pack_name,
                sig.item_id,
                sig.source_key,
                sig.title,
                sig.summary,
                i64::from(sig.signal_score),
                pub_at,
                now
            ],
        )
        .map_err(|e| format!("upsert vault_signals {uid}: {e}"))?;

        let _ = tx.execute(
            "DELETE FROM vault_signal_entities WHERE signal_uid = ?1",
            params![uid],
        );
        let _ = tx.execute(
            "DELETE FROM vault_signals_fts WHERE signal_uid = ?1",
            params![uid],
        );
        let _ = tx.execute(
            "INSERT INTO vault_signals_fts (signal_uid, title, source_key, summary)
             VALUES (?1, ?2, ?3, ?4)",
            params![uid, sig.title, sig.source_key, sig.summary],
        );

        let mut keys: Vec<String> = sig
            .entity_keys
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        if !sig.source_key.trim().is_empty() {
            keys.push(sig.source_key.trim().to_ascii_lowercase());
        }
        keys.sort();
        keys.dedup();
        for ek in keys {
            let _ = tx.execute(
                "INSERT OR IGNORE INTO vault_signal_entities (signal_uid, entity_key)
                 VALUES (?1, ?2)",
                params![uid, ek],
            );
        }

        tx.commit().map_err(|e| format!("commit signal tx: {e}"))
    }

    /// Replace all live state-snapshot signals for `(pack_name, prefix)` (used by stateful packs
    /// to project live holdings weights or server health into `vault_signals.db`).
    pub fn replace_pack_snapshot_signals(
        &self,
        pack_name: &str,
        signals: &[IndexedVaultSignal],
    ) -> Result<(), String> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin snapshot tx: {e}"))?;
        tx.execute(
            "DELETE FROM vault_signal_entities WHERE signal_uid IN (
                SELECT signal_uid FROM vault_signals WHERE pack_name = ?1 AND item_id LIKE 'snapshot:%'
             )",
            params![pack_name],
        )
        .ok();
        tx.execute(
            "DELETE FROM vault_signals_fts WHERE signal_uid IN (
                SELECT signal_uid FROM vault_signals WHERE pack_name = ?1 AND item_id LIKE 'snapshot:%'
             )",
            params![pack_name],
        )
        .ok();
        tx.execute(
            "DELETE FROM vault_signals WHERE pack_name = ?1 AND item_id LIKE 'snapshot:%'",
            params![pack_name],
        )
        .ok();
        tx.commit()
            .map_err(|e| format!("commit clear snapshot: {e}"))?;
        for sig in signals {
            self.upsert_signal(sig)?;
        }
        Ok(())
    }

    /// Query correlated cross-pack signals matching `entity_keys` (exact inverted-index match)
    /// and/or `search_terms` (FTS5 match), excluding `exclude_pack`.
    pub fn correlate(
        &self,
        exclude_pack: &str,
        entity_keys: &[String],
        search_terms: &[String],
        max_total: usize,
    ) -> Vec<CorrelatedSignalHit> {
        if max_total == 0 {
            return Vec::new();
        }
        let Ok(conn) = self.connect() else {
            return Vec::new();
        };
        let mut seen_uids = std::collections::HashSet::new();
        let mut out = Vec::new();

        // 1. Exact entity-key hits (highest precision, ordered by signal_score DESC, updated_at DESC).
        for raw_ek in entity_keys {
            let ek = raw_ek.trim().to_ascii_lowercase();
            if ek.is_empty() {
                continue;
            }
            if let Ok(mut stmt) = conn.prepare(
                "SELECT s.signal_uid, s.pack_name, s.item_id, s.title, s.published_at, s.summary, s.signal_score
                 FROM vault_signal_entities e
                 JOIN vault_signals s ON s.signal_uid = e.signal_uid
                 WHERE e.entity_key = ?1 AND s.pack_name != ?2
                 ORDER BY s.signal_score DESC, s.updated_at DESC
                 LIMIT ?3",
            ) {
                if let Ok(rows) = stmt.query_map(params![ek, exclude_pack, max_total as i64], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        CorrelatedSignalHit {
                            pack: r.get(1)?,
                            item_id: r.get(2)?,
                            title: r.get(3)?,
                            published_at: r.get(4)?,
                            summary: r.get(5)?,
                            signal_score: r.get::<_, i64>(6)?.clamp(0, 5) as u8,
                        },
                    ))
                }) {
                    for (uid, hit) in rows.flatten() {
                        if seen_uids.insert(uid) {
                            out.push(hit);
                            if out.len() >= max_total {
                                return out;
                            }
                        }
                    }
                }
            }
        }

        // 2. FTS5 full-text fallback over `search_terms`.
        let cleaned: Vec<String> = search_terms
            .iter()
            .chain(entity_keys.iter())
            .map(|s| {
                s.chars()
                    .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
                    .collect::<String>()
            })
            .filter(|s| s.len() >= 2)
            .take(6)
            .collect();
        if cleaned.is_empty() {
            return out;
        }
        let fts_expr = cleaned
            .iter()
            .map(|t| format!("\"{t}\""))
            .collect::<Vec<_>>()
            .join(" OR ");
        if let Ok(mut stmt) = conn.prepare(
            "SELECT s.signal_uid, s.pack_name, s.item_id, s.title, s.published_at, s.summary, s.signal_score
             FROM vault_signals_fts f
             JOIN vault_signals s ON s.signal_uid = f.signal_uid
             WHERE vault_signals_fts MATCH ?1 AND s.pack_name != ?2
             ORDER BY s.signal_score DESC, s.updated_at DESC
             LIMIT ?3",
        ) {
            if let Ok(rows) = stmt.query_map(params![fts_expr, exclude_pack, max_total as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    CorrelatedSignalHit {
                        pack: r.get(1)?,
                        item_id: r.get(2)?,
                        title: r.get(3)?,
                        published_at: r.get(4)?,
                        summary: r.get(5)?,
                        signal_score: r.get::<_, i64>(6)?.clamp(0, 5) as u8,
                    },
                ))
            }) {
                for (uid, hit) in rows.flatten() {
                    if seen_uids.insert(uid) {
                        out.push(hit);
                        if out.len() >= max_total {
                            return out;
                        }
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_signal_index_correlates_by_entity_key_and_fts_excluding_self() {
        let tmp = tempfile::tempdir().unwrap();
        let idx = UnifiedVaultSignalIndex::open(tmp.path()).expect("open");
        idx.upsert_signal(&IndexedVaultSignal {
            pack_name: "portfolio".into(),
            item_id: "snapshot:us:NVDA".into(),
            source_key: "us:NVDA".into(),
            title: "NVDA Live Holding (34.1% NAV)".into(),
            summary: "Overweight above 15% max ceiling".into(),
            signal_score: 5,
            published_at: Some("2026-12-30T08:00:00Z".into()),
            entity_keys: vec!["us:NVDA".into(), "cik:0001045810".into()],
        })
        .unwrap();

        let hits = idx.correlate("market", &["cik:0001045810".into()], &[], 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pack, "portfolio");
        assert!(hits[0].summary.contains("Overweight"));

        // Self-exclusion works.
        let self_hits = idx.correlate("portfolio", &["us:NVDA".into()], &["NVDA".into()], 5);
        assert!(self_hits.is_empty());
    }
}
