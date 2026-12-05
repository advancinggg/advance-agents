//! AC-16 — knowledge-map caps (T20: the three caps + determinism + documented
//! drop-order + Trojan-Source sanitization sub-assertion), over the map's own
//! fields (slug, summary, path, entries, freshness, issues).

use advance_context_engine::{
    build_knowledge_map_section, Freshness, KnowledgeMap, KnowledgeTopic, TaskSynthesis, TopicIssue,
};
use advance_shared_types::token_estimate::tokens_from_bytes;

/// `chars/4` rule-of-thumb (same as the crate's `chars_to_tokens`).
fn est_tokens(s: &str) -> usize {
    tokens_from_bytes(s.len())
}

fn topic(slug: &str, entries: u32, summary: &str) -> KnowledgeTopic {
    KnowledgeTopic {
        slug: slug.into(),
        summary: summary.into(),
        path: Some(format!(".agent/memory/root/syntheses/{slug}.md")),
        entries,
        freshness: Some(Freshness::Fresh),
        issues: None,
    }
}

fn synth(task: &str, summary: &str) -> TaskSynthesis {
    TaskSynthesis {
        task_id: task.into(),
        summary: summary.into(),
        path: Some(format!(".agent/memory/root/syntheses/{task}.md")),
        freshness: Some(Freshness::Aging),
        derived_topics: Vec::new(),
    }
}

/// Canonical T20 fixture: 15 topics with long summaries (shortened to 120
/// characters at render) and paths + 8 task syntheses. One topic carries a BiDi
/// override (U+202E) for the sanitization sub-assertion.
fn fixture() -> KnowledgeMap {
    let topic_summary = "x".repeat(236);
    let synth_summary = "y".repeat(796);
    let mut topics: Vec<KnowledgeTopic> = (0..15)
        .map(|i| topic(&format!("topic-{i:02}"), 20 - i, &topic_summary))
        .collect();
    // Inject a Trojan-Source BiDi RIGHT-TO-LEFT OVERRIDE into topic 0's summary.
    topics[0].summary = format!("evil\u{202E}reversed {topic_summary}");
    let task_syntheses: Vec<TaskSynthesis> = (0..8)
        .map(|i| synth(&format!("task-{i}"), &synth_summary))
        .collect();
    KnowledgeMap {
        topics,
        task_syntheses,
        ..Default::default()
    }
}

#[test]
fn t20_three_caps_determinism_drop_order_and_sanitization() {
    let km = fixture();

    // (a) determinism — two calls byte-for-byte equal, and the same bytes
    // whatever order the reader returned the entries in.
    let (s1, t1) = build_knowledge_map_section(&km, 5000);
    let (s2, t2) = build_knowledge_map_section(&km, 5000);
    assert_eq!(s1, s2, "non-deterministic output");
    assert_eq!(t1, t2);
    let mut shuffled = km.clone();
    shuffled.topics.reverse();
    shuffled.task_syntheses.rotate_left(3);
    assert_eq!(
        build_knowledge_map_section(&shuffled, 5000),
        (s1.clone(), t1),
        "the reader's order must not change the bytes"
    );

    let (section, truncated) = (s1, t1);
    assert!(section.starts_with("# Knowledge Map\n"), "{section}");

    // (b) ≤ 500 tokens (effective cap = min(5000, 500) = 500), INCLUDING the
    // truncation marker.
    assert!(
        est_tokens(&section) <= 500,
        "section is {} tok, must be <= 500",
        est_tokens(&section)
    );

    // (c)/(d) count caps: at most 10 topic lines + at most 5 synthesis lines.
    let topic_lines: Vec<&str> = section
        .lines()
        .filter(|l| l.starts_with("- topic-"))
        .collect();
    let synth_lines = section.lines().filter(|l| l.starts_with("- task-")).count();
    assert!(
        topic_lines.len() <= 10,
        "topic count cap (10) exceeded: {}",
        topic_lines.len()
    );
    assert!(
        synth_lines <= 5,
        "synthesis count cap (5) exceeded: {synth_lines}"
    );
    assert!(!topic_lines.is_empty(), "at least one topic should render");
    // The most entries first: topic-00 (20 entries), then topic-01, …
    assert!(
        topic_lines[0].starts_with("- topic-00 (20 entries, fresh): evil reversed x"),
        "{section}"
    );

    // (e) truncation marker present (15 > 10 count cap AND token cap bind).
    assert!(truncated, "truncated flag must be set");
    assert!(
        section.contains("(knowledge-map truncated)"),
        "truncation marker missing"
    );

    // (f) documented drop-order: syntheses are dropped BEFORE topics. The
    // topics exhaust the 500-tok budget here, so ZERO syntheses render.
    assert!(topic_lines.len() < 10, "the token cap binds on topics");
    assert_eq!(
        synth_lines, 0,
        "syntheses must be dropped before topics under a tight budget"
    );

    // (g) every line shown is whole: its summary is shortened, its path is not.
    for line in &topic_lines {
        assert!(
            line.contains("x… → .agent/memory/root/syntheses/topic-"),
            "{line}"
        );
        assert!(line.ends_with(".md"), "{line}");
    }

    // (h) the BiDi override (U+202E) in topic-00 is neutralized — never emitted raw.
    assert!(
        !section.contains('\u{202E}'),
        "BiDi RLO must be sanitized out of the knowledge-map section"
    );
}

/// The "output never > cap including the marker" invariant holds for EVERY
/// caller budget, not just the `KNOWLEDGE_MAP_MAX_TOKENS = 500` the assembler
/// passes: a sweep that covers budgets below header + marker.
#[test]
fn cap_invariant_holds_for_every_budget() {
    let km = fixture();
    for budget in 0_usize..=600 {
        let (section, _truncated) = build_knowledge_map_section(&km, budget);
        let effective_cap = budget.min(500);
        let actual = est_tokens(&section);
        assert!(
            actual <= effective_cap,
            "cap violated at budget={budget}: effective_cap={effective_cap}, \
             section is {actual} tok, section starts: {:?}",
            section.chars().take(80).collect::<String>()
        );
    }
}

/// A small map well under all caps renders fully with NO truncation marker, in
/// the PRD line formats: a topic with its entries, freshness and path; a
/// contested topic first and without a path; a task synthesis with its
/// freshness and path.
#[test]
fn small_map_not_truncated() {
    let km = KnowledgeMap {
        topics: vec![
            topic("t", 2, "short"),
            KnowledgeTopic {
                issues: Some(TopicIssue::Contested),
                ..topic("disputed", 1, "two sources disagree")
            },
        ],
        task_syntheses: vec![synth("task-a", "brief")],
        ..Default::default()
    };
    let (section, truncated) = build_knowledge_map_section(&km, 5000);
    assert!(!truncated);
    assert!(!section.contains("(knowledge-map truncated)"));
    let lines: Vec<&str> = section.lines().filter(|l| l.starts_with("- ")).collect();
    assert_eq!(
        lines,
        vec![
            "- disputed (1 entry, fresh, contested): two sources disagree",
            "- t (2 entries, fresh): short → .agent/memory/root/syntheses/t.md",
            "- task-a (aging): brief → .agent/memory/root/syntheses/task-a.md",
        ],
        "{section}"
    );
}
