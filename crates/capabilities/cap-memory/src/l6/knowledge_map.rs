//! `_knowledge_map.yaml` as the PRD lays it out (§11.3.3 L6 4b, §11.3.2 Tier 1b ⑨): the
//! compiled view of an agent's knowledge that L6 writes at each run and ⑨ reads at each
//! assembly. It is Git-tracked, so rollback-memory restores it with `knowledge.jsonl` and
//! `syntheses/`.
//!
//! The file is read leniently: a field the file leaves out takes its default, unknown
//! fields are ignored, and `freshness` / `issues` stay the words the file names (the
//! reader maps them, keeping a word this build does not know). A file with no
//! `generated_at` is the map of earlier builds (topics of another shape): [`parse_map`]
//! reports it as [`MapRead::OtherShape`].

use std::collections::HashSet;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::clock::{parse_rfc3339, rfc3339_z};
use crate::knowledge::{MemoryEntry, MemoryStatus};

/// The file, in each agent's memory folder.
pub const KNOWLEDGE_MAP_FILENAME: &str = "_knowledge_map.yaml";

/// The topics and task syntheses the file lists at most (PRD §11.3.3).
pub const MAX_MAP_TOPICS: usize = 10;
pub const MAX_MAP_TASK_SYNTHESES: usize = 5;

/// A topic's summary is at most this many characters (the renderer shortens further).
pub const MAP_SUMMARY_MAX_CHARS: usize = 200;

/// How recently the entries behind a topic were created or used (PRD §11.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MapFreshness {
    Fresh,
    Aging,
    Stale,
}

impl MapFreshness {
    /// The word the file uses.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Aging => "aging",
            Self::Stale => "stale",
        }
    }

    /// The freshness of an entry last created or used at `last`, at `now`: under 7 days
    /// fresh, under 30 aging, else stale. A time ahead of `now` is fresh.
    pub fn at(now: SystemTime, last: SystemTime) -> Self {
        let age = now.duration_since(last).unwrap_or(Duration::ZERO);
        if age < Duration::from_secs(7 * 86_400) {
            Self::Fresh
        } else if age < Duration::from_secs(30 * 86_400) {
            Self::Aging
        } else {
            Self::Stale
        }
    }
}

/// One topic: a cluster of the agent's active entries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MapTopic {
    pub slug: String,
    /// The topic's synthesis file; `None` when it has none, and always `None` for a topic
    /// with an issue (PRD H4.3).
    pub path: Option<String>,
    pub summary: String,
    /// The active entries the topic holds.
    pub entries: u32,
    pub freshness: Option<String>,
    /// `contested`, `orphaned` or `None`.
    pub issues: Option<String>,
    /// Whether any active entry in the cluster was handed over from another agent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_handed_over: bool,
}

/// One finished task's synthesis.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MapTaskSynthesis {
    pub task_id: String,
    pub path: Option<String>,
    pub summary: String,
    pub freshness: Option<String>,
    pub derived_topics: Vec<String>,
    /// Whether this synthesis incorporates entries handed over from another agent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_handed_over: bool,
}

/// The file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KnowledgeMapDoc {
    pub generated_at: Option<String>,
    pub topics: Vec<MapTopic>,
    pub task_syntheses: Vec<MapTaskSynthesis>,
}

/// What a map file's text holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MapRead {
    /// A map in the PRD's layout.
    Map(KnowledgeMapDoc),
    /// The map of earlier builds (no `generated_at`).
    OtherShape,
    /// Not a map.
    Malformed,
}

/// Read a map file's text.
pub fn parse_map(text: &str) -> MapRead {
    match serde_yml::from_str::<KnowledgeMapDoc>(text) {
        Ok(doc) if doc.generated_at.is_some() => MapRead::Map(doc),
        Ok(_) => MapRead::OtherShape,
        Err(_) => MapRead::Malformed,
    }
}

/// The file's text for `doc`.
pub fn render_map(doc: &KnowledgeMapDoc) -> Result<String, String> {
    serde_yml::to_string(doc).map_err(|e| e.to_string())
}

/// One cluster L6 classified at a run, as [`build_map`] takes it.
#[derive(Clone, Debug, Default)]
pub struct MapCluster {
    /// `cl-{topic_slug}-{batch suffix}`.
    pub cluster_id: String,
    /// Its entries as the store holds them after the run's marks.
    pub entries: Vec<MemoryEntry>,
    /// The run classified it contested.
    pub contested: bool,
    /// The synthesis file the run wrote for it (relative to the agent's memory folder).
    pub synthesis_path: Option<String>,
    /// Optional classifier-supplied concise topic summary.
    pub summary_override: Option<String>,
}

/// The map of a run at `now` over the clusters it classified. `last_access` tells when an
/// entry was last used (`None`: not since the process started). Each cluster with an active
/// entry is a topic:
/// - `issues`: `contested` when the run classified it so or an entry is contested, else
///   `orphaned` when an entry is, else none;
/// - `entries`: its active entries; `freshness`: of the latest of their created and used
///   times (PRD §11.1.2), none when no time is known;
/// - `summary`: the newest entry's text on one line, cut to [`MAP_SUMMARY_MAX_CHARS`];
/// - `path`: the cluster's synthesis, only for a topic with no issue (PRD H4.3);
/// - `slug`: from the cluster id, made unique with `-2`, `-3`, … in cluster order.
///
/// Topics with an issue come first, then by entries (most first), then by slug; at most
/// [`MAX_MAP_TOPICS`]. Nothing marks a task finished yet, so the map lists no task synthesis.
pub fn build_map(
    now: SystemTime,
    clusters: Vec<MapCluster>,
    last_access: impl Fn(&MemoryEntry) -> Option<SystemTime>,
) -> KnowledgeMapDoc {
    build_map_with_tasks(now, clusters, Vec::new(), last_access)
}

/// Build the knowledge map including eligible completed-task syntheses (`task_syntheses`),
/// hiding any task synthesis whose `derived_topics` names a topic with an issue or a topic
/// that already has its own synthesis (`PRD §11.3.3`).
pub fn build_map_with_tasks(
    now: SystemTime,
    clusters: Vec<MapCluster>,
    task_syntheses: Vec<(MapTaskSynthesis, Option<SystemTime>)>,
    last_access: impl Fn(&MemoryEntry) -> Option<SystemTime>,
) -> KnowledgeMapDoc {
    let mut used: HashSet<String> = HashSet::new();
    let mut topics: Vec<MapTopic> = Vec::new();
    for cluster in clusters {
        let active: Vec<&MemoryEntry> = cluster.entries.iter().filter(|e| e.is_active).collect();
        let Some(newest) = active
            .iter()
            .max_by_key(|e| (parse_rfc3339(&e.created_at), e.id.clone()))
        else {
            continue;
        };
        let has_handed_over = active
            .iter()
            .any(|e| crate::store::handed_over_from(e).is_some());
        let summary_source = active
            .iter()
            .filter(|e| crate::store::handed_over_from(e).is_none())
            .max_by_key(|e| (parse_rfc3339(&e.created_at), e.id.clone()))
            .unwrap_or(newest);
        let issues =
            if cluster.contested || active.iter().any(|e| e.status == MemoryStatus::Contested) {
                Some("contested")
            } else if active.iter().any(|e| e.status == MemoryStatus::Orphaned) {
                Some("orphaned")
            } else {
                None
            };
        let latest = active
            .iter()
            .filter_map(|e| parse_rfc3339(&e.created_at).max(last_access(e)))
            .max();
        let summary = cluster
            .summary_override
            .as_deref()
            .map(|s| one_line(s, MAP_SUMMARY_MAX_CHARS))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| one_line(&summary_source.content, MAP_SUMMARY_MAX_CHARS));
        topics.push(MapTopic {
            slug: unique_slug(topic_slug_of(&cluster.cluster_id), &mut used),
            path: cluster.synthesis_path.filter(|_| issues.is_none()),
            summary,
            entries: u32::try_from(active.len()).unwrap_or(u32::MAX),
            freshness: latest.map(|t| MapFreshness::at(now, t).as_str().to_string()),
            issues: issues.map(str::to_string),
            has_handed_over,
        });
    }
    topics.sort_by(|a, b| {
        b.issues
            .is_some()
            .cmp(&a.issues.is_some())
            .then(b.entries.cmp(&a.entries))
            .then_with(|| a.slug.cmp(&b.slug))
    });
    topics.truncate(MAX_MAP_TOPICS);

    let suppressed_topics: HashSet<&str> = topics
        .iter()
        .filter(|t| t.issues.is_some() || t.path.is_some())
        .map(|t| t.slug.as_str())
        .collect();
    let mut visible_tasks: Vec<(Option<SystemTime>, MapTaskSynthesis)> = task_syntheses
        .into_iter()
        .filter(|(ts, _)| {
            !ts.derived_topics
                .iter()
                .any(|dt| suppressed_topics.contains(dt.as_str()))
        })
        .map(|(mut ts, generated_time)| {
            ts.summary = one_line(&ts.summary, MAP_SUMMARY_MAX_CHARS);
            if let Some(gt) = generated_time {
                ts.freshness = Some(MapFreshness::at(now, gt).as_str().to_string());
            }
            (generated_time, ts)
        })
        .collect();
    visible_tasks.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.task_id.cmp(&b.1.task_id)));
    let task_syntheses: Vec<MapTaskSynthesis> = visible_tasks
        .into_iter()
        .take(MAX_MAP_TASK_SYNTHESES)
        .map(|(_, ts)| ts)
        .collect();

    KnowledgeMapDoc {
        generated_at: Some(rfc3339_z(now)),
        topics,
        task_syntheses,
    }
}

/// The topic slug a cluster id `cl-{slug}-{suffix}` carries (`topic` when it carries none).
pub fn topic_slug_of(cluster_id: &str) -> String {
    cluster_id
        .strip_prefix("cl-")
        .and_then(|rest| rest.rfind('-').map(|i| rest[..i].to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "topic".to_string())
}

fn unique_slug(base: String, used: &mut HashSet<String>) -> String {
    let mut slug = base.clone();
    let mut n = 2u32;
    while !used.insert(slug.clone()) {
        slug = format!("{base}-{n}");
        n = n.saturating_add(1);
    }
    slug
}

/// `text` on one line (each run of whitespace or control characters one space), cut to
/// `max` characters.
fn one_line(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in text.chars() {
        if c.is_whitespace() || c.is_control() {
            gap = !out.is_empty();
            continue;
        }
        if gap {
            out.push(' ');
            gap = false;
        }
        out.push(c);
    }
    out.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::MemoryType;

    const DAY: u64 = 86_400;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn entry(id: &str, created_at: &str, content: &str, status: MemoryStatus) -> MemoryEntry {
        MemoryEntry {
            id: id.into(),
            agent_id: "a".into(),
            entry_type: MemoryType::Fact,
            content: content.into(),
            tags: vec![],
            created_at: created_at.into(),
            task_origin: None,
            is_active: true,
            superseded_by: None,
            status,
            supersession_reason: None,
            cluster_id: None,
            sources: vec![],
        }
    }

    fn cluster(id: &str, entries: Vec<MemoryEntry>) -> MapCluster {
        MapCluster {
            cluster_id: id.into(),
            entries,
            contested: false,
            synthesis_path: None,
            summary_override: None,
        }
    }

    // 2026-11-14T22:13:20Z.
    const NOW: u64 = 1_794_694_400;

    #[test]
    fn freshness_bands() {
        let now = at(NOW);
        assert_eq!(
            MapFreshness::at(now, at(NOW - 6 * DAY)),
            MapFreshness::Fresh
        );
        assert_eq!(
            MapFreshness::at(now, at(NOW - 7 * DAY)),
            MapFreshness::Aging
        );
        assert_eq!(
            MapFreshness::at(now, at(NOW - 29 * DAY)),
            MapFreshness::Aging
        );
        assert_eq!(
            MapFreshness::at(now, at(NOW - 30 * DAY)),
            MapFreshness::Stale
        );
        assert_eq!(MapFreshness::at(now, at(NOW + DAY)), MapFreshness::Fresh);
    }

    #[test]
    fn a_topic_per_cluster_with_its_summary_freshness_and_issue() {
        use MemoryStatus::Active;
        let doc = build_map(
            at(NOW),
            vec![
                cluster(
                    "cl-pricing-b0c1d2e3",
                    vec![
                        entry("e1", "2026-10-01T00:00:00Z", "old\nline", Active),
                        entry("e2", "2026-11-10T00:00:00Z", "the  newest\tfact", Active),
                    ],
                ),
                cluster(
                    "cl-travel-b0c1d2e3",
                    vec![
                        entry("e3", "2026-09-01T00:00:00Z", "x", Active),
                        entry("e4", "2026-09-02T00:00:00Z", "y", MemoryStatus::Orphaned),
                    ],
                ),
            ],
            |_| None,
        );
        assert_eq!(doc.generated_at.as_deref(), Some("2026-11-14T22:13:20Z"));
        assert_eq!(doc.topics.len(), 2);
        // The topic with an issue comes first.
        assert_eq!(doc.topics[0].slug, "travel");
        assert_eq!(doc.topics[0].issues.as_deref(), Some("orphaned"));
        assert_eq!(doc.topics[0].freshness.as_deref(), Some("stale"));
        assert_eq!(doc.topics[1].slug, "pricing");
        assert_eq!(doc.topics[1].summary, "the newest fact");
        assert_eq!(doc.topics[1].entries, 2);
        assert_eq!(doc.topics[1].freshness.as_deref(), Some("fresh"));
        assert_eq!(doc.topics[1].issues, None);
        assert!(doc.task_syntheses.is_empty());
    }

    #[test]
    fn a_use_refreshes_and_an_issue_drops_the_path() {
        let mut c = cluster(
            "cl-pricing-b0c1d2e3",
            vec![
                entry("e1", "2026-01-01T00:00:00Z", "a", MemoryStatus::Active),
                entry("e2", "2026-01-02T00:00:00Z", "b", MemoryStatus::Active),
            ],
        );
        c.synthesis_path = Some("syntheses/pricing.md".into());
        let doc = build_map(at(NOW), vec![c.clone()], |e| {
            (e.id == "e1").then(|| at(NOW - DAY))
        });
        assert_eq!(doc.topics[0].freshness.as_deref(), Some("fresh"));
        assert_eq!(doc.topics[0].path.as_deref(), Some("syntheses/pricing.md"));
        c.contested = true;
        let doc = build_map(at(NOW), vec![c], |_| None);
        assert_eq!(doc.topics[0].issues.as_deref(), Some("contested"));
        assert_eq!(
            doc.topics[0].path, None,
            "a topic with an issue has no path"
        );
    }

    #[test]
    fn inactive_entries_do_not_count_and_slugs_stay_unique() {
        let mut gone = entry(
            "e9",
            "2026-11-01T00:00:00Z",
            "gone",
            MemoryStatus::Superseded,
        );
        gone.is_active = false;
        let doc = build_map(
            at(NOW),
            vec![
                cluster("cl-pricing-aaaaaaaa", vec![gone.clone()]),
                cluster(
                    "cl-pricing-bbbbbbbb",
                    vec![
                        entry("e1", "2026-11-01T00:00:00Z", "a", MemoryStatus::Active),
                        gone.clone(),
                    ],
                ),
                cluster(
                    "cl-pricing-cccccccc",
                    vec![entry(
                        "e2",
                        "2026-11-01T00:00:00Z",
                        "b",
                        MemoryStatus::Active,
                    )],
                ),
                cluster(
                    "nonsense",
                    vec![entry("e3", "not a time", "c", MemoryStatus::Active)],
                ),
            ],
            |_| None,
        );
        let slugs: Vec<&str> = doc.topics.iter().map(|t| t.slug.as_str()).collect();
        assert_eq!(slugs, vec!["pricing", "pricing-2", "topic"]);
        assert!(doc.topics.iter().all(|t| t.entries == 1));
        assert_eq!(doc.topics[2].freshness, None, "no known time, no freshness");
    }

    #[test]
    fn at_most_ten_topics_most_entries_first() {
        let clusters: Vec<MapCluster> = (0..12u32)
            .map(|i| {
                let entries = (0..=i)
                    .map(|j| {
                        entry(
                            &format!("e{i}-{j}"),
                            "2026-11-01T00:00:00Z",
                            "x",
                            MemoryStatus::Active,
                        )
                    })
                    .collect();
                cluster(&format!("cl-t{i:02}-aaaaaaaa"), entries)
            })
            .collect();
        let doc = build_map(at(NOW), clusters, |_| None);
        assert_eq!(doc.topics.len(), MAX_MAP_TOPICS);
        assert_eq!(doc.topics[0].slug, "t11");
        assert_eq!(doc.topics[9].slug, "t02");
    }

    #[test]
    fn the_summary_is_cut_on_a_character_boundary() {
        let long = "界".repeat(300);
        let doc = build_map(
            at(NOW),
            vec![cluster(
                "cl-x-aaaaaaaa",
                vec![entry(
                    "e1",
                    "2026-11-01T00:00:00Z",
                    &long,
                    MemoryStatus::Active,
                )],
            )],
            |_| None,
        );
        assert_eq!(doc.topics[0].summary.chars().count(), MAP_SUMMARY_MAX_CHARS);
    }

    #[test]
    fn parse_tells_the_shapes_apart_and_round_trips() {
        let doc = build_map(
            at(NOW),
            vec![cluster(
                "cl-pricing-aaaaaaaa",
                vec![entry(
                    "e1",
                    "2026-11-01T00:00:00Z",
                    "a: b",
                    MemoryStatus::Active,
                )],
            )],
            |_| None,
        );
        let text = render_map(&doc).unwrap();
        assert_eq!(parse_map(&text), MapRead::Map(doc));
        let old = "topics:\n- topic_slug: pricing\n  synthesis_path: syntheses/pricing.md\n  cluster_id: cl-pricing-aaaaaaaa\n  tokens: 50\ntask_syntheses: []\n";
        assert_eq!(parse_map(old), MapRead::OtherShape);
        assert_eq!(parse_map("topics: 7\n"), MapRead::Malformed);
        assert_eq!(
            parse_map("generated_at: 2026-11-14T22:13:20Z\ntopics:\n- entries: -1\n"),
            MapRead::Malformed
        );
        // Words this build does not know stay as the file names them.
        let odd = "generated_at: 2026-11-14T22:13:20Z\ntopics:\n- slug: s\n  freshness: ripe\n  issues: disputed\n  extra: 1\n";
        let MapRead::Map(m) = parse_map(odd) else {
            panic!("a map")
        };
        assert_eq!(m.topics[0].freshness.as_deref(), Some("ripe"));
        assert_eq!(m.topics[0].issues.as_deref(), Some("disputed"));
    }

    #[test]
    fn map_marks_handed_over_topics_and_prefers_own_summary() {
        let own = entry(
            "own-1",
            "2026-11-01T00:00:00Z",
            "root own note",
            MemoryStatus::Active,
        );
        let mut inherited = entry(
            "inh-2",
            "2026-11-02T00:00:00Z",
            "child secret note",
            MemoryStatus::Active,
        );
        inherited.tags.push("from-agent:child".into());
        let doc = build_map(
            at(NOW),
            vec![cluster("cl-mixed-aaaaaaaa", vec![own, inherited])],
            |_| None,
        );
        assert_eq!(doc.topics.len(), 1);
        assert!(doc.topics[0].has_handed_over);
        assert_eq!(doc.topics[0].summary, "root own note");
        let text = render_map(&doc).unwrap();
        assert!(text.contains("has_handed_over: true"), "{text}");
        assert_eq!(parse_map(&text), MapRead::Map(doc));
    }
}
