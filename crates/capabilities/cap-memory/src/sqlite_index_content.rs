//! The rows [`RusqliteSqliteIndex`] keeps for recall's ⑮ (MODULE-010): the vectors and
//! access counts of the knowledge entries (`cap_memory_index`), and the content index of the
//! agents' workspaces (`cap_content_index`, with its keyword index `cap_content_fts`, an FTS5
//! table whose rowid is the content row's). See [`crate::content_index`].

use rusqlite::{params, OptionalExtension};

use crate::content_index::{ContentIndexRow, ContentStamp, ContentVector};
use crate::sqlite_index::MemoryIndexRow;
use crate::sqlite_index_rusqlite::{
    blob_to_embedding, collect_rows, embedding_to_blob, has_column, whitespace,
    RusqliteSqliteIndex, SqliteIndexError,
};

/// The columns of a memory row, in the order [`row_to_memory`] reads them.
pub(crate) const MEMORY_COLUMNS: &str = "agent_id, memory_id, epistemic_status, updated_at, \
     content, created_at, embedding, embedding_model, access_count, last_accessed";

/// The columns of a content row, in the order [`row_to_content`] reads them.
const CONTENT_COLUMNS: &str = "agent_id, path, preview, modified, size, embedding, \
     embedding_model, access_count, last_accessed, updated_at";

/// The statuses of a knowledge entry recall finds (PRD §8.5.2b: `superseded` and
/// `forgotten` entries are not active).
const RECALLABLE_STATUSES: &str = "'active', 'contested', 'orphaned'";

pub(crate) fn row_to_memory(r: &rusqlite::Row<'_>) -> rusqlite::Result<MemoryIndexRow> {
    let embedding: Option<Vec<u8>> = r.get(6)?;
    let access_count: i64 = r.get(8)?;
    Ok(MemoryIndexRow {
        agent_id: r.get(0)?,
        memory_id: r.get(1)?,
        epistemic_status: r.get(2)?,
        updated_at: r.get(3)?,
        content: r.get(4)?,
        created_at: r.get(5)?,
        embedding: embedding.map(|blob| blob_to_embedding(&blob)),
        embedding_model: r.get(7)?,
        access_count: u32::try_from(access_count.max(0)).unwrap_or(u32::MAX),
        last_accessed: r.get(9)?,
    })
}

fn row_to_content(r: &rusqlite::Row<'_>) -> rusqlite::Result<ContentIndexRow> {
    let embedding: Option<Vec<u8>> = r.get(5)?;
    let size: i64 = r.get(4)?;
    let access_count: i64 = r.get(7)?;
    Ok(ContentIndexRow {
        agent_id: r.get(0)?,
        path: r.get(1)?,
        preview: r.get(2)?,
        modified: r.get(3)?,
        size: u64::try_from(size.max(0)).unwrap_or(0),
        embedding: embedding.map(|blob| blob_to_embedding(&blob)),
        embedding_model: r.get(6)?,
        access_count: u32::try_from(access_count.max(0)).unwrap_or(u32::MAX),
        last_accessed: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

fn sql(e: rusqlite::Error) -> SqliteIndexError {
    SqliteIndexError::Sql(e.to_string())
}

/// Add `column`, declared `decl`, to `table` unless it is there. Another opener may add it
/// between the look and the statement: finding it there is what was wanted.
pub(crate) fn ensure_column(
    conn: &rusqlite::Connection,
    table: &str,
    column: &str,
    decl: &str,
) -> Result<(), SqliteIndexError> {
    if has_column(conn, table, column)? {
        return Ok(());
    }
    // `table`, `column` and `decl` are this module's own identifiers, never caller input.
    match conn.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"),
        [],
    ) {
        Ok(_) => Ok(()),
        Err(_) if has_column(conn, table, column)? => Ok(()),
        Err(e) => Err(sql(e)),
    }
}

/// The columns a memory row gained for recall (an index created before has the first four
/// only).
pub(crate) fn ensure_memory_recall_columns(
    conn: &rusqlite::Connection,
) -> Result<(), SqliteIndexError> {
    for (column, decl) in [
        ("content", "TEXT NOT NULL DEFAULT ''"),
        ("created_at", "TEXT NOT NULL DEFAULT ''"),
        ("embedding", "BLOB"),
        ("embedding_model", "TEXT"),
        ("access_count", "INTEGER NOT NULL DEFAULT 0"),
        ("last_accessed", "TEXT"),
    ] {
        ensure_column(conn, "cap_memory_index", column, decl)?;
    }
    Ok(())
}

/// An FTS5 query for `keywords`: each one a quoted phrase, any of them (MODULE-004's
/// `build_match_expression`).
fn match_expression(keywords: &[String]) -> String {
    keywords
        .iter()
        .map(|keyword| format!("\"{}\"", keyword.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" OR ")
}

impl RusqliteSqliteIndex {
    /// [`crate::SqliteIndex::upsert_memory`]: every column of the row, but a row written
    /// again with its text unchanged and no vector keeps its vector, and its access counts
    /// never go down.
    pub fn try_upsert_memory(&self, row: &MemoryIndexRow) -> Result<(), SqliteIndexError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO cap_memory_index
               (agent_id, memory_id, epistemic_status, updated_at, content, created_at,
                embedding, embedding_model, access_count, last_accessed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(agent_id, memory_id) DO UPDATE SET
               epistemic_status = excluded.epistemic_status,
               updated_at       = excluded.updated_at,
               content          = excluded.content,
               created_at       = excluded.created_at,
               embedding        = CASE
                   WHEN excluded.embedding IS NULL
                    AND cap_memory_index.content = excluded.content
                   THEN cap_memory_index.embedding ELSE excluded.embedding END,
               embedding_model  = CASE
                   WHEN excluded.embedding IS NULL
                    AND cap_memory_index.content = excluded.content
                   THEN cap_memory_index.embedding_model ELSE excluded.embedding_model END,
               access_count     = max(cap_memory_index.access_count, excluded.access_count),
               last_accessed    = CASE
                   WHEN excluded.last_accessed IS NULL THEN cap_memory_index.last_accessed
                   WHEN cap_memory_index.last_accessed IS NULL THEN excluded.last_accessed
                   ELSE max(cap_memory_index.last_accessed, excluded.last_accessed) END",
            params![
                row.agent_id,
                row.memory_id,
                row.epistemic_status,
                row.updated_at,
                row.content,
                row.created_at,
                row.embedding.as_deref().map(embedding_to_blob),
                row.embedding_model,
                i64::from(row.access_count),
                row.last_accessed,
            ],
        )
        .map_err(sql)?;
        Ok(())
    }

    pub fn try_get_memory(
        &self,
        agent_id: &str,
        memory_id: &str,
    ) -> Result<Option<MemoryIndexRow>, SqliteIndexError> {
        let conn = self.conn()?;
        conn.query_row(
            &format!(
                "SELECT {MEMORY_COLUMNS} FROM cap_memory_index
                 WHERE agent_id = ?1 AND memory_id = ?2"
            ),
            params![agent_id, memory_id],
            row_to_memory,
        )
        .optional()
        .map_err(sql)
    }

    pub fn try_list_memory(&self, agent_id: &str) -> Result<Vec<MemoryIndexRow>, SqliteIndexError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {MEMORY_COLUMNS} FROM cap_memory_index WHERE agent_id = ?1"
            ))
            .map_err(sql)?;
        let rows = stmt
            .query_map(params![agent_id], row_to_memory)
            .map_err(sql)?;
        collect_rows(rows)
    }

    /// [`crate::SqliteIndex::list_memory_not_of_model`] as one bounded query.
    pub fn try_list_memory_not_of_model(
        &self,
        agent_id: &str,
        model: &str,
        limit: usize,
    ) -> Result<Vec<MemoryIndexRow>, SqliteIndexError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {MEMORY_COLUMNS} FROM cap_memory_index
                 WHERE agent_id = ?1
                   AND epistemic_status IN ({RECALLABLE_STATUSES})
                   AND trim(content, ?4) != ''
                   AND (embedding IS NULL OR length(embedding) = 0
                        OR embedding_model IS NOT ?2)
                 ORDER BY created_at DESC, memory_id
                 LIMIT ?3"
            ))
            .map_err(sql)?;
        let rows = stmt
            .query_map(
                params![
                    agent_id,
                    model,
                    i64::try_from(limit).unwrap_or(i64::MAX),
                    whitespace()
                ],
                row_to_memory,
            )
            .map_err(sql)?;
        collect_rows(rows)
    }

    /// [`crate::SqliteIndex::list_memory_vectors`] as one query.
    pub fn try_list_memory_vectors(
        &self,
        agent_id: &str,
        model: Option<&str>,
    ) -> Result<Vec<MemoryIndexRow>, SqliteIndexError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {MEMORY_COLUMNS} FROM cap_memory_index
                 WHERE agent_id = ?1
                   AND epistemic_status IN ({RECALLABLE_STATUSES})
                   AND trim(content, ?3) != ''
                   AND embedding IS NOT NULL AND length(embedding) > 0
                   AND embedding_model IS ?2
                 ORDER BY created_at DESC, memory_id
                 LIMIT ?4"
            ))
            .map_err(sql)?;
        let rows = stmt
            .query_map(
                params![
                    agent_id,
                    model,
                    whitespace(),
                    i64::try_from(crate::MEMORY_VECTORS_READ).unwrap_or(i64::MAX)
                ],
                row_to_memory,
            )
            .map_err(sql)?;
        collect_rows(rows)
    }

    /// [`crate::SqliteIndex::set_memory_embedding`] as one `UPDATE`.
    pub fn try_set_memory_embedding(
        &self,
        agent_id: &str,
        memory_id: &str,
        content: &str,
        embedding: &[f32],
        model: &str,
    ) -> Result<bool, SqliteIndexError> {
        let conn = self.conn()?;
        let changed = conn
            .execute(
                "UPDATE cap_memory_index SET embedding = ?1, embedding_model = ?2
                 WHERE agent_id = ?3 AND memory_id = ?4 AND content = ?5",
                params![
                    embedding_to_blob(embedding),
                    model,
                    agent_id,
                    memory_id,
                    content
                ],
            )
            .map_err(sql)?;
        Ok(changed > 0)
    }

    /// [`crate::SqliteIndex::touch_memory`] in one transaction.
    pub fn try_touch_memory(
        &self,
        agent_id: &str,
        memory_ids: &[String],
        at: &str,
    ) -> Result<(), SqliteIndexError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction().map_err(sql)?;
        for memory_id in memory_ids {
            tx.execute(
                "UPDATE cap_memory_index
                 SET access_count = access_count + 1, last_accessed = ?1
                 WHERE agent_id = ?2 AND memory_id = ?3",
                params![at, agent_id, memory_id],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)
    }

    /// [`crate::SqliteIndex::move_memory_rows`] in one transaction.
    pub fn try_move_memory_rows(
        &self,
        from: &str,
        to: &str,
        memory_ids: &[String],
    ) -> Result<usize, SqliteIndexError> {
        let mut conn = self.conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(sql)?;
        let mut moved = 0;
        for memory_id in memory_ids {
            moved += tx
                .execute(
                    "UPDATE OR REPLACE cap_memory_index SET agent_id = ?1
                     WHERE agent_id = ?2 AND memory_id = ?3",
                    params![to, from, memory_id],
                )
                .map_err(sql)?;
        }
        tx.commit().map_err(sql)?;
        Ok(moved)
    }

    pub fn try_delete_memory(
        &self,
        agent_id: &str,
        memory_id: &str,
    ) -> Result<(), SqliteIndexError> {
        let conn = self.conn()?;
        conn.execute(
            "DELETE FROM cap_memory_index WHERE agent_id = ?1 AND memory_id = ?2",
            params![agent_id, memory_id],
        )
        .map_err(sql)?;
        Ok(())
    }

    /// [`crate::SqliteIndex::upsert_content`]: the row and its keyword entry, in one
    /// transaction. A row's rowid (`id`) does not change when it is written again, and its
    /// keyword entry is the one of that rowid; a row with no preview has none. A row written
    /// again with its preview unchanged and no vector keeps its vector, and its access counts
    /// never go down.
    pub fn try_upsert_content(&self, row: &ContentIndexRow) -> Result<(), SqliteIndexError> {
        let mut conn = self.conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(sql)?;
        tx.execute(
            "INSERT INTO cap_content_index
               (agent_id, path, preview, modified, size, embedding, embedding_model,
                access_count, last_accessed, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(agent_id, path) DO UPDATE SET
               preview         = excluded.preview,
               modified        = excluded.modified,
               size            = excluded.size,
               embedding       = CASE
                   WHEN excluded.embedding IS NULL
                    AND cap_content_index.preview = excluded.preview
                   THEN cap_content_index.embedding ELSE excluded.embedding END,
               embedding_model = CASE
                   WHEN excluded.embedding IS NULL
                    AND cap_content_index.preview = excluded.preview
                   THEN cap_content_index.embedding_model ELSE excluded.embedding_model END,
               access_count    = max(cap_content_index.access_count, excluded.access_count),
               last_accessed   = CASE
                   WHEN excluded.last_accessed IS NULL THEN cap_content_index.last_accessed
                   WHEN cap_content_index.last_accessed IS NULL THEN excluded.last_accessed
                   ELSE max(cap_content_index.last_accessed, excluded.last_accessed) END,
               updated_at      = excluded.updated_at",
            params![
                row.agent_id,
                row.path,
                row.preview,
                row.modified,
                i64::try_from(row.size).unwrap_or(i64::MAX),
                row.embedding.as_deref().map(embedding_to_blob),
                row.embedding_model,
                i64::from(row.access_count),
                row.last_accessed,
                row.updated_at,
            ],
        )
        .map_err(sql)?;
        let rowid: i64 = tx
            .query_row(
                "SELECT rowid FROM cap_content_index WHERE agent_id = ?1 AND path = ?2",
                params![row.agent_id, row.path],
                |r| r.get(0),
            )
            .map_err(sql)?;
        tx.execute(
            "DELETE FROM cap_content_fts WHERE rowid = ?1",
            params![rowid],
        )
        .map_err(sql)?;
        if !row.preview.is_empty() {
            tx.execute(
                "INSERT INTO cap_content_fts (rowid, path, preview) VALUES (?1, ?2, ?3)",
                params![rowid, row.path, row.preview],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)
    }

    pub fn try_get_content(
        &self,
        agent_id: &str,
        path: &str,
    ) -> Result<Option<ContentIndexRow>, SqliteIndexError> {
        let conn = self.conn()?;
        conn.query_row(
            &format!(
                "SELECT {CONTENT_COLUMNS} FROM cap_content_index
                 WHERE agent_id = ?1 AND path = ?2"
            ),
            params![agent_id, path],
            row_to_content,
        )
        .optional()
        .map_err(sql)
    }

    /// [`crate::SqliteIndex::delete_content`]: the row and its keyword entry, together.
    pub fn try_delete_content(&self, agent_id: &str, path: &str) -> Result<(), SqliteIndexError> {
        let mut conn = self.conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(sql)?;
        tx.execute(
            "DELETE FROM cap_content_fts WHERE rowid IN
               (SELECT rowid FROM cap_content_index WHERE agent_id = ?1 AND path = ?2)",
            params![agent_id, path],
        )
        .map_err(sql)?;
        tx.execute(
            "DELETE FROM cap_content_index WHERE agent_id = ?1 AND path = ?2",
            params![agent_id, path],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)
    }

    pub fn try_list_content_stamps(
        &self,
        agent_id: &str,
    ) -> Result<Vec<ContentStamp>, SqliteIndexError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare("SELECT path, modified, size FROM cap_content_index WHERE agent_id = ?1")
            .map_err(sql)?;
        let rows = stmt
            .query_map(params![agent_id], |r| {
                let size: i64 = r.get(2)?;
                Ok(ContentStamp {
                    path: r.get(0)?,
                    modified: r.get(1)?,
                    size: u64::try_from(size.max(0)).unwrap_or(0),
                })
            })
            .map_err(sql)?;
        collect_rows(rows)
    }

    /// [`crate::SqliteIndex::list_content_vectors`] as one bounded query.
    pub fn try_list_content_vectors(
        &self,
        agent_id: &str,
        model: Option<&str>,
        window: usize,
    ) -> Result<Vec<ContentVector>, SqliteIndexError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT path, embedding, modified, access_count, last_accessed
                 FROM cap_content_index
                 WHERE agent_id = ?1 AND preview <> ''
                   AND embedding IS NOT NULL AND length(embedding) > 0
                   AND embedding_model IS ?2
                 ORDER BY modified DESC, path
                 LIMIT ?3",
            )
            .map_err(sql)?;
        let rows = stmt
            .query_map(
                params![agent_id, model, i64::try_from(window).unwrap_or(i64::MAX)],
                |r| {
                    let blob: Vec<u8> = r.get(1)?;
                    let access_count: i64 = r.get(3)?;
                    Ok(ContentVector {
                        path: r.get(0)?,
                        embedding: blob_to_embedding(&blob),
                        modified: r.get(2)?,
                        access_count: u32::try_from(access_count.max(0)).unwrap_or(u32::MAX),
                        last_accessed: r.get(4)?,
                    })
                },
            )
            .map_err(sql)?;
        collect_rows(rows)
    }

    /// [`crate::SqliteIndex::search_content_keywords`]: FTS5 over the paths and previews,
    /// ranked by `bm25()` (lower is better).
    pub fn try_search_content_keywords(
        &self,
        agent_id: &str,
        keywords: &[String],
        limit: usize,
    ) -> Result<Vec<(String, f64)>, SqliteIndexError> {
        if keywords.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT c.path, bm25(cap_content_fts) AS rank
                 FROM cap_content_fts JOIN cap_content_index c ON c.rowid = cap_content_fts.rowid
                 WHERE cap_content_fts MATCH ?1 AND c.agent_id = ?2
                 ORDER BY rank, c.path
                 LIMIT ?3",
            )
            .map_err(sql)?;
        let rows = stmt
            .query_map(
                params![
                    match_expression(keywords),
                    agent_id,
                    i64::try_from(limit).unwrap_or(i64::MAX)
                ],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?)),
            )
            .map_err(sql)?;
        collect_rows(rows)
    }

    /// [`crate::SqliteIndex::touch_content`] in one transaction.
    pub fn try_touch_content(
        &self,
        agent_id: &str,
        paths: &[String],
        at: &str,
    ) -> Result<(), SqliteIndexError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction().map_err(sql)?;
        for path in paths {
            tx.execute(
                "UPDATE cap_content_index
                 SET access_count = access_count + 1, last_accessed = ?1
                 WHERE agent_id = ?2 AND path = ?3",
                params![at, agent_id, path],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)
    }

    /// [`crate::SqliteIndex::list_content_not_of_model`] as one bounded query.
    pub fn try_list_content_not_of_model(
        &self,
        agent_id: &str,
        model: &str,
        limit: usize,
    ) -> Result<Vec<ContentIndexRow>, SqliteIndexError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {CONTENT_COLUMNS} FROM cap_content_index
                 WHERE agent_id = ?1 AND preview <> ''
                   AND (embedding IS NULL OR length(embedding) = 0
                        OR embedding_model IS NOT ?2)
                 ORDER BY modified DESC, path
                 LIMIT ?3"
            ))
            .map_err(sql)?;
        let rows = stmt
            .query_map(
                params![agent_id, model, i64::try_from(limit).unwrap_or(i64::MAX)],
                row_to_content,
            )
            .map_err(sql)?;
        collect_rows(rows)
    }

    /// [`crate::SqliteIndex::set_content_embedding`] as one `UPDATE`.
    pub fn try_set_content_embedding(
        &self,
        agent_id: &str,
        path: &str,
        preview: &str,
        embedding: &[f32],
        model: &str,
    ) -> Result<bool, SqliteIndexError> {
        let conn = self.conn()?;
        let changed = conn
            .execute(
                "UPDATE cap_content_index SET embedding = ?1, embedding_model = ?2
                 WHERE agent_id = ?3 AND path = ?4 AND preview = ?5",
                params![embedding_to_blob(embedding), model, agent_id, path, preview],
            )
            .map_err(sql)?;
        Ok(changed > 0)
    }
}
