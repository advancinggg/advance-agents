//! Crate tests for the dep-light `KnowledgeMapReader` real implementation
//! (`knowledge_map_reader::ProjectingKnowledgeMap`). Proves real projected
//! content directly AND that it reaches the assembled Tier-1b section through
//! the existing `build_tier1b` render path, with untrusted text sanitized at
//! render, and that a map with nothing to show adds no section.

use std::collections::HashMap;

use advance_context_engine::{
    build_tier1b, Freshness, KnowledgeFact, KnowledgeMap, KnowledgeMapReader, KnowledgeRecord,
    KnowledgeTopic, ProjectingKnowledgeMap, TaskSynthesis, TopicIssue, KNOWLEDGE_MAP_MAX_TOKENS,
};
use async_trait::async_trait;

fn reader_with(agent: &str, records: Vec<KnowledgeRecord>) -> ProjectingKnowledgeMap {
    let mut m = HashMap::new();
    m.insert(agent.to_string(), records);
    ProjectingKnowledgeMap::new(m)
}

fn topic(slug: &str, summary: &str) -> KnowledgeRecord {
    KnowledgeRecord::Topic(KnowledgeTopic {
        slug: slug.into(),
        summary: summary.into(),
        path: Some(format!(".agent/memory/agent-1/syntheses/{slug}.md")),
        entries: 3,
        freshness: Some(Freshness::Fresh),
        issues: None,
    })
}

fn synthesis(task_id: &str, summary: &str) -> KnowledgeRecord {
    KnowledgeRecord::Synthesis(TaskSynthesis {
        task_id: task_id.into(),
        summary: summary.into(),
        path: Some(format!(".agent/memory/agent-1/syntheses/{task_id}.md")),
        freshness: Some(Freshness::Aging),
        derived_topics: Vec::new(),
    })
}

fn fact(content: &str) -> KnowledgeRecord {
    KnowledgeRecord::Fact(KnowledgeFact {
        content: content.into(),
        ..Default::default()
    })
}

async fn tier1b_text(reader: &dyn KnowledgeMapReader, agent: &str) -> String {
    build_tier1b(reader, agent, KNOWLEDGE_MAP_MAX_TOKENS)
        .await
        .iter()
        .map(|m| m.content.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn projects_records_into_topics_syntheses_and_facts() {
    let reader = reader_with(
        "a",
        vec![
            topic("auth", "uses magic links"),
            synthesis("task-1", "did the thing"),
            fact("the build is green"),
            topic("db", "postgres"),
        ],
    );
    let km = reader.read_knowledge_map("a").await.unwrap();
    assert_eq!(km.topics.len(), 2);
    // Order preserved within each kind; the fields as given (raw).
    assert_eq!(km.topics[0].slug, "auth");
    assert_eq!(km.topics[0].summary, "uses magic links");
    assert_eq!(
        km.topics[0].path.as_deref(),
        Some(".agent/memory/agent-1/syntheses/auth.md")
    );
    assert_eq!(km.topics[1].slug, "db");
    assert_eq!(km.task_syntheses.len(), 1);
    assert_eq!(km.task_syntheses[0].task_id, "task-1");
    assert_eq!(km.task_syntheses[0].summary, "did the thing");
    assert_eq!(km.task_syntheses[0].freshness, Some(Freshness::Aging));
    assert_eq!(
        km.recent_facts,
        vec![KnowledgeFact {
            content: "the build is green".into(),
            contested: false,
            orphaned: false,
        }]
    );
}

#[tokio::test]
async fn unknown_agent_is_none() {
    let reader = reader_with("a", vec![topic("x", "y")]);
    assert!(reader.read_knowledge_map("other").await.is_none());
}

#[tokio::test]
async fn agent_with_no_records_is_none() {
    let reader = reader_with("a", vec![]);
    assert!(reader.read_knowledge_map("a").await.is_none());
}

#[tokio::test]
async fn tier1b_renders_real_knowledge_content() {
    let reader = reader_with(
        "agent-1",
        vec![
            synthesis("task-7", "shipped the login"),
            topic("auth-flow", "magic links primary"),
        ],
    );
    let joined = tier1b_text(&reader, "agent-1").await;
    // The REAL projected topic/synthesis content reaches the assembled Tier-1b
    // section (vs the stub `None` → empty section), in the PRD line formats.
    assert!(joined.starts_with("# Knowledge Map\n"), "{joined}");
    assert!(
        joined.contains(
            "- auth-flow (3 entries, fresh): magic links primary → \
             .agent/memory/agent-1/syntheses/auth-flow.md\n"
        ),
        "expected the real topic line in tier1b: {joined}"
    );
    assert!(
        joined.contains(
            "- task-7 (aging): shipped the login → .agent/memory/agent-1/syntheses/task-7.md\n"
        ),
        "expected the real synthesis line in tier1b: {joined}"
    );
    assert!(
        joined.find("- auth-flow").unwrap() < joined.find("- task-7").unwrap(),
        "topics come before task syntheses: {joined}"
    );
}

#[tokio::test]
async fn untrusted_body_is_sanitized_at_render() {
    // A topic summary carrying a BiDi RLO override mark (U+202E) and a forged
    // heading — untrusted, model-written. The reader returns it raw; the render
    // path (build_knowledge_map_section) sanitizes it.
    let reader = reader_with(
        "agent-1",
        vec![topic("t", "before\u{202E}after\n# Heading")],
    );
    let km = reader.read_knowledge_map("agent-1").await.unwrap();
    assert!(
        km.topics[0].summary.contains('\u{202E}'),
        "the reader is raw"
    );
    let joined = tier1b_text(&reader, "agent-1").await;
    assert!(!joined.is_empty(), "topic should render a section");
    assert!(
        !joined.contains('\u{202E}'),
        "BiDi RLO override must be sanitized at render, not pass through verbatim"
    );
    assert!(
        !joined.lines().any(|l| l.starts_with("# Heading")),
        "no forged heading line: {joined}"
    );
}

/// While the map shows nothing, the facts the reader gave are listed, without
/// tags; once a topic is there, the map is shown instead.
#[tokio::test]
async fn tier1b_lists_the_facts_while_the_map_shows_nothing() {
    let facts_only = reader_with(
        "agent-1",
        vec![
            fact("deploy-key-rotates-every-ninety-days"),
            KnowledgeRecord::Fact(KnowledgeFact {
                content: "prefer-tabs-over-spaces-house-style".into(),
                contested: true,
                orphaned: false,
            }),
        ],
    );
    let joined = tier1b_text(&facts_only, "agent-1").await;
    assert!(joined.starts_with("# Knowledge Map\n"), "{joined}");
    assert!(
        joined.contains(
            "- deploy-key-rotates-every-ninety-days\n\
             - prefer-tabs-over-spaces-house-style (contested)\n"
        ),
        "{joined}"
    );

    // A topic to show — orphaned, with no summary and no path — so the map is
    // shown and the facts are not.
    let with_map = reader_with(
        "agent-1",
        vec![
            fact("a fact"),
            KnowledgeRecord::Topic(KnowledgeTopic {
                slug: "pricing".into(),
                entries: 2,
                issues: Some(TopicIssue::Orphaned),
                ..Default::default()
            }),
        ],
    );
    let joined = tier1b_text(&with_map, "agent-1").await;
    assert!(
        joined.contains("- pricing (2 entries, orphaned)\n"),
        "{joined}"
    );
    assert!(!joined.contains("a fact"), "{joined}");
}

/// A reader that hands back a fixed map.
struct Fixed(Option<KnowledgeMap>);

#[async_trait]
impl KnowledgeMapReader for Fixed {
    async fn read_knowledge_map(&self, _agent_id: &str) -> Option<KnowledgeMap> {
        self.0.clone()
    }
}

/// A map with nothing to show — empty, blank, or only task syntheses with no
/// task id — and no fact adds no system message.
#[tokio::test]
async fn a_map_with_nothing_to_show_adds_no_system_message() {
    let nothing = [
        None,
        Some(KnowledgeMap::default()),
        Some(KnowledgeMap {
            topics: vec![KnowledgeTopic {
                slug: " \n ".into(),
                summary: "no slug".into(),
                ..Default::default()
            }],
            task_syntheses: vec![TaskSynthesis {
                summary: "no task id".into(),
                ..Default::default()
            }],
            recent_facts: vec![KnowledgeFact::default()],
        }),
    ];
    for km in nothing {
        let msgs = build_tier1b(&Fixed(km.clone()), "agent-1", KNOWLEDGE_MAP_MAX_TOKENS).await;
        assert!(msgs.is_empty(), "{km:?} → {msgs:?}");
    }
}
