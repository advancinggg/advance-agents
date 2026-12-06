//! ⑮ (PRD §11.3.2; MODULE-010): the knowledge entries and the files of the agent's workspace
//! recall finds, read from the cap-memory index the post-processor keeps — the memory rows,
//! which mirror the entries with their texts and vectors, and the content index of the
//! workspace (`cap_memory::content_index`).
//!
//! - **Knowledge entries**: the agent's entries recall can find (`active`, `contested`,
//!   `orphaned`; PRD §8.5.2b) whose vector is of the query's model, from
//!   [`RECALL_MIN_SIMILARITY`] up, ranked by PRD §8.5.1's adjusted score — an entry is its own
//!   parent, as MODULE-004 scores one, and its status weighs in (PRD §8.5.2b) —, the
//!   [`RECALL_MAX_MEMORIES`] best. The snippet is the entry's text.
//! - **Files**: searched two ways (PRD §8.3.1) — the [`CONTENT_RECALL_ROWS`] most recently
//!   modified files whose vector is of the query's model, from [`RECALL_MIN_SIMILARITY`] up,
//!   and the [`CONTENT_KEYWORD_HITS`] best by FTS5's bm25 over path and preview of the query's
//!   keywords (MODULE-004's `extract_keywords`, less [`KEYWORD_STOP_WORDS`]), its rank made a
//!   score by `score_from_fts_rank`, from [`RECALL_MIN_SIMILARITY`] up as well: a word that
//!   half the files or more hold weighs next to nothing in bm25, so a hit on such words alone
//!   is no hit. A file both find keeps the higher score. They are ranked by the adjusted
//!   score with no parent score — no description of a directory is kept, and MODULE-004
//!   scores a file under none with 0 —, the [`RECALL_MAX_CONTENTS`] best. The snippet is the
//!   start of the file's preview. A file is recalled only as the index read it: one whose
//!   size or modification time is not the row's — changed, replaced or gone since the turn
//!   end that scanned it — is no hit until the next scan reads it again
//!   ([`SqliteIndexRecall::with_workspace_root`]); of the ranked files, the
//!   [`CONTENT_HITS_CHECKED`] best are looked at.
//! - **Access**: each entry and file a read returns counts one access more, at the read
//!   (PRD §8.4: the hotness and the decay of the adjusted score weigh them).

use std::collections::HashMap;

use advance_context_engine::ports::{ContentHit, MemoryHit};
use advance_database::{compute_adjusted_score, SearchResult, Source};
use cap_memory::ContentIndexRow;
use chrono::{DateTime, Utc};

use super::{same_embedding_model, QueryModel, SqliteIndexRecall, RECALL_MIN_SIMILARITY};

/// Knowledge entries a recall read returns, at most.
pub(super) const RECALL_MAX_MEMORIES: usize = 5;
/// Files a recall read returns, at most.
pub(super) const RECALL_MAX_CONTENTS: usize = 5;
/// The most recently modified files whose vectors a recall read compares with its query.
pub(super) const CONTENT_RECALL_ROWS: usize = 1024;
/// Files the keyword search returns, at most.
pub(super) const CONTENT_KEYWORD_HITS: usize = 10;
/// The bytes of a file's preview its hit carries: more than `# Recalled Context` shows.
const CONTENT_SNIPPET_BYTES: usize = 1024;
/// The ranked files a recall read looks at for its hits, at most: when the best of them have
/// all changed since the scan, the read gives up rather than check every file.
pub(super) const CONTENT_HITS_CHECKED: usize = RECALL_MAX_CONTENTS * 4;
/// English function words the keyword search of the files leaves out: they name no topic,
/// and in a small workspace, where few files hold them, bm25 would weigh them as it weighs a
/// rare word.
pub(super) const KEYWORD_STOP_WORDS: &[&str] = &[
    "about",
    "above",
    "after",
    "again",
    "all",
    "am",
    "an",
    "and",
    "any",
    "are",
    "as",
    "at",
    "be",
    "because",
    "been",
    "before",
    "being",
    "below",
    "between",
    "both",
    "but",
    "by",
    "can",
    "could",
    "did",
    "do",
    "does",
    "doing",
    "down",
    "during",
    "each",
    "few",
    "for",
    "from",
    "further",
    "had",
    "has",
    "have",
    "having",
    "he",
    "her",
    "here",
    "hers",
    "herself",
    "him",
    "himself",
    "his",
    "how",
    "if",
    "in",
    "into",
    "is",
    "it",
    "its",
    "itself",
    "just",
    "me",
    "more",
    "most",
    "my",
    "myself",
    "no",
    "nor",
    "not",
    "now",
    "of",
    "off",
    "on",
    "once",
    "only",
    "or",
    "other",
    "our",
    "ours",
    "ourselves",
    "out",
    "over",
    "own",
    "same",
    "she",
    "should",
    "so",
    "some",
    "such",
    "than",
    "that",
    "the",
    "their",
    "theirs",
    "them",
    "themselves",
    "then",
    "there",
    "these",
    "they",
    "this",
    "those",
    "through",
    "to",
    "too",
    "under",
    "until",
    "up",
    "very",
    "was",
    "we",
    "were",
    "what",
    "when",
    "where",
    "which",
    "while",
    "who",
    "whom",
    "why",
    "will",
    "with",
    "would",
    "you",
    "your",
    "yours",
    "yourself",
    "yourselves",
];

fn parse_utc(at: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(at)
        .ok()
        .map(|at| at.with_timezone(&Utc))
}

fn epoch() -> DateTime<Utc> {
    DateTime::<Utc>::from(std::time::SystemTime::UNIX_EPOCH)
}

/// The start of `text`, at most `max` bytes, cut back to a whole character.
fn start_of(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// What the scoring of a file found by recall reads of its row.
struct FileCandidate {
    similarity: f32,
    modified: String,
    access_count: u32,
    last_accessed: Option<String>,
}

impl SqliteIndexRecall {
    /// ⑮'s knowledge entries (see the module doc).
    pub(super) fn memory_hits(
        &self,
        query_embedding: &[f32],
        query_model: &QueryModel,
        now: DateTime<Utc>,
    ) -> Vec<MemoryHit> {
        let Some(required) = query_model.required_of_rows() else {
            return Vec::new();
        };
        let handed_over_ids = match &self.memory_store {
            Some(store) if !store.allows_handed_over(&self.write_agent_id) => {
                store.handed_over_ids(&self.write_agent_id)
            }
            _ => std::collections::HashSet::new(),
        };
        let rows = self
            .index
            .list_memory_vectors(&self.write_agent_id, required)
            .unwrap_or_default();
        let mut hits: Vec<MemoryHit> = rows
            .into_iter()
            .filter(|row| {
                !handed_over_ids.contains(&row.memory_id)
                    && cap_memory::is_recallable_status(&row.epistemic_status)
                    && same_embedding_model(row.embedding_model.as_deref(), required)
                    && !row.content.trim().is_empty()
            })
            .filter_map(|row| {
                let similarity = advance_context_engine::cosine_similarity(
                    query_embedding,
                    row.embedding.as_deref()?,
                )?;
                if similarity.is_nan() || similarity < RECALL_MIN_SIMILARITY {
                    return None;
                }
                let created = parse_utc(&row.created_at)
                    .or_else(|| parse_utc(&row.updated_at))
                    .unwrap_or_else(epoch);
                let scored = SearchResult {
                    self_score: similarity,
                    access_count: row.access_count,
                    last_modified: created,
                    last_accessed: row.last_accessed.as_deref().and_then(parse_utc),
                    source: Source::Memory,
                    status: Some(row.epistemic_status.clone()),
                    created_at: created,
                };
                // An entry has no directory above it: it is its own parent (MODULE-004).
                let adjusted_score = compute_adjusted_score(&scored, similarity, now);
                adjusted_score.is_finite().then_some(MemoryHit {
                    id: row.memory_id,
                    adjusted_score,
                    snippet: Some(row.content),
                })
            })
            .collect();
        // Best first; ties by id.
        hits.sort_by(|a, b| {
            b.adjusted_score
                .total_cmp(&a.adjusted_score)
                .then_with(|| a.id.cmp(&b.id))
        });
        hits.truncate(RECALL_MAX_MEMORIES);
        hits
    }

    /// ⑮'s files (see the module doc).
    pub(super) fn content_hits(
        &self,
        query: &str,
        query_embedding: &[f32],
        query_model: &QueryModel,
        now: DateTime<Utc>,
    ) -> Vec<ContentHit> {
        let agent = self.write_agent_id.as_str();
        let mut candidates: HashMap<String, FileCandidate> = HashMap::new();
        // The semantic half.
        if let Some(required) = query_model.required_of_rows() {
            for row in self
                .index
                .list_content_vectors(agent, required, CONTENT_RECALL_ROWS)
                .unwrap_or_default()
            {
                let Some(similarity) =
                    advance_context_engine::cosine_similarity(query_embedding, &row.embedding)
                else {
                    continue;
                };
                if similarity >= RECALL_MIN_SIMILARITY {
                    candidates.insert(
                        row.path,
                        FileCandidate {
                            similarity,
                            modified: row.modified,
                            access_count: row.access_count,
                            last_accessed: row.last_accessed,
                        },
                    );
                }
            }
        }
        // The keyword half.
        let keywords: Vec<String> = advance_database::fts_adapter::extract_keywords(query)
            .into_iter()
            .filter(|keyword| !KEYWORD_STOP_WORDS.contains(&keyword.as_str()))
            .collect();
        if !keywords.is_empty() {
            for (path, rank) in self
                .index
                .search_content_keywords(agent, &keywords, CONTENT_KEYWORD_HITS)
                .unwrap_or_default()
            {
                let score = advance_database::fts_adapter::score_from_fts_rank(rank);
                if score.is_nan() || score < RECALL_MIN_SIMILARITY {
                    continue;
                }
                if let Some(found) = candidates.get_mut(&path) {
                    found.similarity = found.similarity.max(score);
                    continue;
                }
                let Some(row) = self.index.get_content(agent, &path).ok().flatten() else {
                    continue;
                };
                candidates.insert(
                    path,
                    FileCandidate {
                        similarity: score,
                        modified: row.modified,
                        access_count: row.access_count,
                        last_accessed: row.last_accessed,
                    },
                );
            }
        }
        let mut ranked: Vec<(String, f32)> = candidates
            .into_iter()
            .filter_map(|(path, found)| {
                let modified = parse_utc(&found.modified).unwrap_or_else(epoch);
                let scored = SearchResult {
                    self_score: found.similarity,
                    access_count: found.access_count,
                    last_modified: modified,
                    last_accessed: found.last_accessed.as_deref().and_then(parse_utc),
                    source: Source::Content,
                    status: None,
                    created_at: modified,
                };
                // No description of a directory is kept: no parent score (MODULE-004 gives 0
                // to a file under none).
                let adjusted_score = compute_adjusted_score(&scored, 0.0, now);
                adjusted_score.is_finite().then_some((path, adjusted_score))
            })
            .collect();
        // Best first; ties by path.
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        // The previews of the files that made it, read now: a row may have changed or gone
        // since it was listed, and one with no preview any more is no hit — nor a file that
        // is not what its row read.
        let mut hits = Vec::new();
        for (path, adjusted_score) in ranked.into_iter().take(CONTENT_HITS_CHECKED) {
            if hits.len() >= RECALL_MAX_CONTENTS {
                break;
            }
            let Some(row) = self.index.get_content(agent, &path).ok().flatten() else {
                continue;
            };
            if row.preview.trim().is_empty() || !self.as_indexed(&row) {
                continue;
            }
            hits.push(ContentHit {
                id: path,
                adjusted_score,
                snippet: Some(start_of(&row.preview, CONTENT_SNIPPET_BYTES)),
            });
        }
        hits
    }

    /// Whether the file of `row` is what the index read: a regular file of the size and
    /// modification time the row records. Only its metadata is read; with no workspace root,
    /// every row is.
    fn as_indexed(&self, row: &ContentIndexRow) -> bool {
        let Some(root) = &self.workspace_root else {
            return true;
        };
        std::fs::symlink_metadata(root.join(&row.path)).is_ok_and(|meta| {
            meta.is_file()
                && meta.len() == row.size
                && meta
                    .modified()
                    .is_ok_and(|at| cap_memory::modified_stamp(at) == row.modified)
        })
    }

    /// The entries and files a read returned count one access more, at `now` (PRD §8.4).
    /// Best effort: a count the index could not write is one access less.
    pub(super) fn touch(
        &self,
        memories: &[MemoryHit],
        contents: &[ContentHit],
        now: DateTime<Utc>,
    ) {
        let at = now.to_rfc3339();
        if !memories.is_empty() {
            let ids: Vec<String> = memories.iter().map(|hit| hit.id.clone()).collect();
            let _ = self.index.touch_memory(&self.write_agent_id, &ids, &at);
        }
        if !contents.is_empty() {
            let paths: Vec<String> = contents.iter().map(|hit| hit.id.clone()).collect();
            let _ = self.index.touch_content(&self.write_agent_id, &paths, &at);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use advance_context_engine::ports::UnifiedSearchPort;
    use cap_memory::{ContentIndexRow, InMemorySqliteIndex, MemoryIndexRow, SqliteIndex};

    use super::super::SqliteIndexRecall;

    /// The recall read of the root, its query vectors of `embed-a`.
    fn recall_of(index: Arc<InMemorySqliteIndex>) -> SqliteIndexRecall {
        SqliteIndexRecall::new(index, "root", &["agent:root".to_string()])
            .with_query_model(Arc::new(|_: &[f32]| Some("embed-a".to_string())))
    }

    fn entry(id: &str, status: &str, vector: &[f32], model: &str) -> MemoryIndexRow {
        MemoryIndexRow {
            agent_id: "root".into(),
            memory_id: id.into(),
            epistemic_status: status.into(),
            updated_at: "2026-11-20T00:00:00Z".into(),
            content: format!("the text of {id}"),
            created_at: "2026-11-20T00:00:00Z".into(),
            embedding: Some(vector.to_vec()),
            embedding_model: Some(model.into()),
            access_count: 0,
            last_accessed: None,
        }
    }

    fn file(path: &str, preview: &str, vector: Option<&[f32]>) -> ContentIndexRow {
        ContentIndexRow {
            agent_id: "root".into(),
            path: path.into(),
            preview: preview.into(),
            modified: "2026-11-20T00:00:00.000000000Z".into(),
            size: preview.len() as u64,
            embedding: vector.map(<[f32]>::to_vec),
            embedding_model: vector.map(|_| "embed-a".to_string()),
            access_count: 0,
            last_accessed: None,
            updated_at: "2026-11-20T00:00:00Z".into(),
        }
    }

    /// ⑮'s knowledge entries: those recall can find, of the query's model, similar enough,
    /// ranked by the adjusted score — a contested entry's boost puts it first —; each one
    /// returned counts the read, and no other.
    #[tokio::test]
    async fn recall_finds_the_entries_of_the_query_model_and_counts_the_read() {
        let index = Arc::new(InMemorySqliteIndex::default());
        index.upsert_memory(entry("m-close", "active", &[1.0, 0.0], "embed-a"));
        index.upsert_memory(entry("m-doubted", "contested", &[0.9, 0.1], "embed-a"));
        index.upsert_memory(entry("m-far", "active", &[0.0, 1.0], "embed-a"));
        index.upsert_memory(entry("m-replaced", "superseded", &[1.0, 0.0], "embed-a"));
        index.upsert_memory(entry("m-other-model", "active", &[1.0, 0.0], "embed-b"));
        let found = recall_of(index.clone())
            .search_other_tasks("agent:root", "anything", &[1.0, 0.0], None)
            .await
            .unwrap();
        let ids: Vec<&str> = found.memories.iter().map(|hit| hit.id.as_str()).collect();
        assert_eq!(ids, ["m-doubted", "m-close"]);
        assert_eq!(
            found.memories[1].snippet.as_deref(),
            Some("the text of m-close")
        );
        assert!(found.memories[0].adjusted_score > found.memories[1].adjusted_score);
        assert!(found.contents.is_empty());
        let read = index.get_memory("root", "m-close").unwrap();
        assert_eq!(read.access_count, 1);
        assert!(read.last_accessed.is_some());
        assert_eq!(index.get_memory("root", "m-far").unwrap().access_count, 0);
        // Under an id the read does not know, nothing is found, and nothing counted.
        let none = recall_of(index.clone())
            .search_other_tasks("agent:stranger", "anything", &[1.0, 0.0], None)
            .await
            .unwrap();
        assert!(none.memories.is_empty());
        assert_eq!(index.get_memory("root", "m-close").unwrap().access_count, 1);
    }

    /// ⑮'s files: found by their vectors and by the query's keywords, a file both find once;
    /// each one returned counts the read; the snippet is the start of the preview, and a
    /// file with no preview is never found.
    #[tokio::test]
    async fn recall_finds_files_by_their_vectors_and_by_keyword() {
        let index = Arc::new(InMemorySqliteIndex::default());
        for row in [
            file("notes/close.md", "About the harvest.", Some(&[1.0, 0.0])),
            file("notes/far.md", "Nothing alike.", Some(&[0.0, 1.0])),
            file("notes/tomatoes.md", "Tomatoes need sun.", None),
            file("notes/both.md", "When tomatoes ripen.", Some(&[0.8, 0.2])),
            file("photo.png", "", None),
        ] {
            index.upsert_content(row).unwrap();
        }
        let found = recall_of(index.clone())
            .search_other_tasks("agent:root", "when do tomatoes ripen", &[1.0, 0.0], None)
            .await
            .unwrap();
        let mut paths: Vec<&str> = found.contents.iter().map(|hit| hit.id.as_str()).collect();
        paths.sort();
        assert_eq!(
            paths,
            ["notes/both.md", "notes/close.md", "notes/tomatoes.md"]
        );
        let tomatoes = found
            .contents
            .iter()
            .find(|hit| hit.id == "notes/tomatoes.md")
            .unwrap();
        assert_eq!(tomatoes.snippet.as_deref(), Some("Tomatoes need sun."));
        for path in ["notes/both.md", "notes/close.md", "notes/tomatoes.md"] {
            let row = index.get_content("root", path).unwrap().unwrap();
            assert_eq!(row.access_count, 1, "{path}");
        }
        assert_eq!(
            index
                .get_content("root", "notes/far.md")
                .unwrap()
                .unwrap()
                .access_count,
            0
        );
    }

    /// ⑮ recalls a file only as the index read it: one changed or gone since — its size or
    /// modification time not its row's — is no hit, and its read is not counted.
    #[tokio::test]
    async fn a_file_changed_since_it_was_read_is_not_recalled() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        std::fs::write(root.join("kept.md"), "Tomatoes need sun.").unwrap();
        std::fs::write(root.join("changed.md"), "Tomatoes need water.").unwrap();
        let read = |name: &str, preview: &str| {
            let meta = std::fs::symlink_metadata(root.join(name)).unwrap();
            ContentIndexRow {
                modified: cap_memory::modified_stamp(meta.modified().unwrap()),
                size: meta.len(),
                ..file(name, preview, Some(&[1.0, 0.0]))
            }
        };
        let index = Arc::new(InMemorySqliteIndex::default());
        index
            .upsert_content(read("kept.md", "Tomatoes need sun."))
            .unwrap();
        index
            .upsert_content(read("changed.md", "Tomatoes need water."))
            .unwrap();
        index
            .upsert_content(file("gone.md", "Tomatoes need care.", Some(&[1.0, 0.0])))
            .unwrap();
        std::fs::write(root.join("changed.md"), "Tomatoes need more water.").unwrap();

        let found = recall_of(index.clone())
            .with_workspace_root(root)
            .search_other_tasks("agent:root", "tomatoes", &[1.0, 0.0], None)
            .await
            .unwrap();
        let paths: Vec<&str> = found.contents.iter().map(|hit| hit.id.as_str()).collect();
        assert_eq!(paths, ["kept.md"]);
        for path in ["changed.md", "gone.md"] {
            let row = index.get_content("root", path).unwrap().unwrap();
            assert_eq!(row.access_count, 0, "{path}");
        }
        // Without the workspace, the rows are taken as they are.
        let unchecked = recall_of(index.clone())
            .search_other_tasks("agent:root", "tomatoes", &[1.0, 0.0], None)
            .await
            .unwrap();
        assert_eq!(unchecked.contents.len(), 3);
    }

    /// A file's snippet is the start of its preview, cut at a whole character.
    #[test]
    fn a_snippet_is_the_start_of_the_preview() {
        let long = "é".repeat(super::CONTENT_SNIPPET_BYTES);
        let snippet = super::start_of(&long, super::CONTENT_SNIPPET_BYTES);
        assert_eq!(snippet.len(), super::CONTENT_SNIPPET_BYTES);
        let odd = format!("a{long}");
        let snippet = super::start_of(&odd, super::CONTENT_SNIPPET_BYTES);
        assert_eq!(snippet.len(), super::CONTENT_SNIPPET_BYTES - 1);
        assert_eq!(super::start_of("short", 10), "short");
    }

    /// The SQLite index of a scratch home, holding `files` (path, preview, vector).
    fn sqlite_index_of(
        dir: &tempfile::TempDir,
        files: &[(&str, &str, Option<&[f32]>)],
    ) -> Arc<cap_memory::RusqliteSqliteIndex> {
        let index = Arc::new(
            cap_memory::RusqliteSqliteIndex::open(dir.path().join("index.sqlite")).unwrap(),
        );
        for (path, preview, vector) in files {
            index.upsert_content(file(path, preview, *vector)).unwrap();
        }
        index
    }

    /// The paths of the files `query` recalls from `index`, its query vector `vector`.
    async fn recalled_paths(
        index: Arc<cap_memory::RusqliteSqliteIndex>,
        query: &str,
        vector: &[f32],
    ) -> Vec<String> {
        let found = SqliteIndexRecall::new(index, "root", &["agent:root".to_string()])
            .with_query_model(Arc::new(|_: &[f32]| Some("embed-a".to_string())))
            .search_other_tasks("agent:root", query, vector, None)
            .await
            .unwrap();
        let mut paths: Vec<String> = found.contents.into_iter().map(|hit| hit.id).collect();
        paths.sort();
        paths
    }

    /// On the SQLite index, FTS5's bm25 finds a file by the words of the query it holds, and
    /// the query's function words find nothing: in this workspace one file alone holds "the",
    /// which bm25 would weigh as a rare word.
    #[tokio::test]
    async fn the_keyword_half_finds_a_files_words_and_leaves_out_function_words() {
        let dir = tempfile::tempdir().unwrap();
        let index = sqlite_index_of(
            &dir,
            &[
                (
                    "notes/shed.md",
                    "Shed key: on its hook, by its back door.",
                    None,
                ),
                ("notes/parcel.md", "Pick up the parcel.", None),
                ("notes/garden.md", "Garden plan, spring.", None),
                ("notes/kitchen.md", "Kitchen list.", None),
                ("notes/dentist.md", "Dentist, Friday.", None),
            ],
        );
        let far = [0.0, 1.0];
        assert_eq!(
            recalled_paths(index.clone(), "where is the shed key?", &far).await,
            ["notes/shed.md"]
        );
        // Function words, and a word no file holds.
        assert!(recalled_paths(index, "where is the one?", &far)
            .await
            .is_empty());
    }

    /// A word that half the files or more hold weighs next to nothing in bm25: a hit on it
    /// alone is no hit.
    #[tokio::test]
    async fn a_keyword_most_files_hold_finds_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let index = sqlite_index_of(
            &dir,
            &[
                ("plans/garden.md", "Garden plan, spring.", None),
                ("plans/kitchen.md", "Kitchen plan.", None),
                ("plans/trip.md", "Trip plan to the coast.", None),
                ("notes/dentist.md", "Dentist, Friday.", None),
            ],
        );
        assert!(recalled_paths(index.clone(), "plans", &[0.0, 1.0])
            .await
            .is_empty());
        assert_eq!(
            recalled_paths(index, "dentist", &[0.0, 1.0]).await,
            ["notes/dentist.md"]
        );
    }

    /// On the SQLite index, a file the query shares no word with is found by its vector.
    #[tokio::test]
    async fn the_vector_half_finds_a_file_that_shares_no_word_with_the_query() {
        let dir = tempfile::tempdir().unwrap();
        let index = sqlite_index_of(
            &dir,
            &[
                (
                    "notes/greenhouse.md",
                    "The heater switches on below six degrees.",
                    Some(&[1.0, 0.0]),
                ),
                ("notes/parcel.md", "Pick up the parcel.", Some(&[0.0, 1.0])),
            ],
        );
        assert_eq!(
            recalled_paths(index, "glasshouse warming temperature", &[1.0, 0.0]).await,
            ["notes/greenhouse.md"]
        );
    }

    /// A recall checks the freshness of the [`super::CONTENT_HITS_CHECKED`] best files ranked
    /// and no more: when they all changed since the scan read them, it returns no file, though
    /// the file ranked after them is as the scan read it.
    #[tokio::test]
    async fn a_recall_checks_a_bounded_number_of_files() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let index = Arc::new(InMemorySqliteIndex::default());
        let checked = super::CONTENT_HITS_CHECKED;
        let mut step = 0.0_f32;
        for i in 0..=checked {
            let name = format!("f{i:02}.md");
            std::fs::write(root.join(&name), "Tomatoes.").unwrap();
            let meta = std::fs::symlink_metadata(root.join(&name)).unwrap();
            // Each a little further from the query's vector than the one before it.
            let vector = [1.0, step];
            step += 0.01;
            index
                .upsert_content(ContentIndexRow {
                    modified: cap_memory::modified_stamp(meta.modified().unwrap()),
                    // Every file but the last changed since the scan read it.
                    size: if i < checked {
                        meta.len() + 1
                    } else {
                        meta.len()
                    },
                    ..file(&name, "Tomatoes.", Some(&vector))
                })
                .unwrap();
        }
        let found = recall_of(index)
            .with_workspace_root(root)
            .search_other_tasks("agent:root", "weather", &[1.0, 0.0], None)
            .await
            .unwrap();
        let paths: Vec<&str> = found.contents.iter().map(|hit| hit.id.as_str()).collect();
        assert!(paths.is_empty(), "{paths:?}");
    }
}
