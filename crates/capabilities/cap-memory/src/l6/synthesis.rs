//! L6 Step 3b — synthesis generation + the 5-gate check (AC-33). MODULE-011
//! §1.3.6 step 4. Internal cap-memory seam; production wires MODULE-009, Slice
//! C ships `StubSynthesisGenerator`. §2.10 `max_syntheses=3` per L6 run is
//! enforced by the runnable.

use async_trait::async_trait;

use crate::knowledge::{MemoryEntry, MemorySource, MemoryStatus};

use super::classifier::ClusterClassification;

/// §2.10 `memory.l6.max_syntheses`.
pub const MAX_SYNTHESES: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SynthesisGate {
    EntriesCount,
    Consistent,
    HasFileRef,
    NoContested,
    NoOrphaned,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SynthesisGateResult {
    Pass,
    Fail {
        gate: SynthesisGate,
        reason: &'static str,
    },
}

/// AC-33 5-gate check (ALL must pass), evaluated in the §1.3.6 PRD order:
/// (a) entries ≥ 3, (b) classification = consistent, (c) ≥ 1 entry with a
/// file-ref source, (d) NO contested entries, (e) NO orphaned entries.
pub fn should_synthesize(
    cluster: &[MemoryEntry],
    classification: ClusterClassification,
) -> SynthesisGateResult {
    if cluster.len() < 3 {
        return SynthesisGateResult::Fail {
            gate: SynthesisGate::EntriesCount,
            reason: "cluster must have >= 3 entries",
        };
    }
    if classification != ClusterClassification::Consistent {
        return SynthesisGateResult::Fail {
            gate: SynthesisGate::Consistent,
            reason: "Step 3a classification must be consistent",
        };
    }
    let has_file_ref = cluster.iter().any(|e| {
        e.sources
            .iter()
            .any(|s| matches!(s, MemorySource::FileRef { .. }))
    });
    if !has_file_ref {
        return SynthesisGateResult::Fail {
            gate: SynthesisGate::HasFileRef,
            reason: "cluster must contain >= 1 entry with a file-ref source",
        };
    }
    if cluster.iter().any(|e| e.status == MemoryStatus::Contested) {
        return SynthesisGateResult::Fail {
            gate: SynthesisGate::NoContested,
            reason: "cluster must contain NO contested entries",
        };
    }
    if cluster.iter().any(|e| e.status == MemoryStatus::Orphaned) {
        return SynthesisGateResult::Fail {
            gate: SynthesisGate::NoOrphaned,
            reason: "cluster must contain NO orphaned entries",
        };
    }
    SynthesisGateResult::Pass
}

#[derive(Clone, Debug)]
pub struct SynthesisInput {
    pub cluster_id: String,
    pub topic_slug: String,
    pub entries: Vec<MemoryEntry>,
}

#[derive(Clone, Debug)]
pub struct TaskSynthesisInput {
    pub task_id: String,
    pub title: String,
    pub brief: String,
    pub key_decisions: Vec<String>,
    pub findings: Vec<String>,
    pub generated_at: String,
    pub derived_topics: Vec<String>,
    pub has_handed_over: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskSynthesisOutput {
    pub task_id: String,
    pub path: String,
    pub summary: String,
    pub content: String,
    pub generated_at: String,
    pub derived_topics: Vec<String>,
    pub has_handed_over: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Synthesis {
    pub path: String,
    pub content: String,
}

/// Sanitize a task id and title into a safe `syntheses/task-<id>-<title>.md` relative path.
pub fn task_synthesis_path(task_id: &str, title: &str) -> String {
    let clean_part = |s: &str, max_len: usize| -> String {
        let mut out = String::new();
        let mut prev_dash = false;
        for ch in s.to_lowercase().chars() {
            if ch.is_ascii_alphanumeric() {
                out.push(ch);
                prev_dash = false;
            } else if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
            if out.len() >= max_len {
                break;
            }
        }
        while out.ends_with('-') {
            out.pop();
        }
        out
    };
    let id_part = {
        let stripped = task_id.strip_prefix("task-").unwrap_or(task_id);
        let c = clean_part(stripped, 24);
        if c.is_empty() {
            "item".to_string()
        } else {
            c
        }
    };
    let title_part = clean_part(title, 24);
    if title_part.is_empty() {
        format!("syntheses/task-{id_part}.md")
    } else {
        format!("syntheses/task-{id_part}-{title_part}.md")
    }
}

/// Render YAML frontmatter + Markdown body for a topic synthesis (`PRD §11.3.3`).
pub fn render_topic_synthesis_markdown(
    topic_slug: &str,
    generated_at: &str,
    source_entries: &[String],
    body: &str,
) -> String {
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!("topic: {}\n", yaml_quote(topic_slug)));
    out.push_str(&format!("generated_at: {}\n", yaml_quote(generated_at)));
    if source_entries.is_empty() {
        out.push_str("source_entries: []\n");
    } else {
        out.push_str("source_entries:\n");
        for id in source_entries {
            out.push_str(&format!("  - {}\n", yaml_quote(id)));
        }
    }
    out.push_str("---\n\n");
    out.push_str(body.trim());
    out.push('\n');
    out
}

/// Render YAML frontmatter + Markdown body for a completed-task synthesis (`PRD §11.3.3`).
pub fn render_task_synthesis_markdown(
    task_id: &str,
    title: &str,
    generated_at: &str,
    derived_topics: &[String],
    source_findings: usize,
    body: &str,
) -> String {
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str("kind: task-synthesis\n");
    out.push_str(&format!("task_id: {}\n", yaml_quote(task_id)));
    out.push_str(&format!("title: {}\n", yaml_quote(title)));
    out.push_str(&format!("generated_at: {}\n", yaml_quote(generated_at)));
    if derived_topics.is_empty() {
        out.push_str("derived_topics: []\n");
    } else {
        out.push_str("derived_topics:\n");
        for topic in derived_topics {
            out.push_str(&format!("  - {}\n", yaml_quote(topic)));
        }
    }
    out.push_str(&format!("source_findings: {source_findings}\n"));
    out.push_str("---\n\n");
    out.push_str(body.trim());
    out.push('\n');
    out
}

fn yaml_quote(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\n', '\r'], " ");
    format!("\"{escaped}\"")
}

#[async_trait]
pub trait SynthesisGenerator: Send + Sync {
    async fn generate(&self, input: &SynthesisInput) -> Result<Synthesis, String>;

    async fn generate_task(
        &self,
        input: &TaskSynthesisInput,
    ) -> Result<Option<TaskSynthesisOutput>, String> {
        let _ = input;
        Ok(None)
    }
}

#[derive(Clone, Debug, Default)]
pub struct StubSynthesisGenerator;

#[async_trait]
impl SynthesisGenerator for StubSynthesisGenerator {
    async fn generate(&self, input: &SynthesisInput) -> Result<Synthesis, String> {
        Ok(Synthesis {
            path: format!("syntheses/{}.md", input.topic_slug),
            content: format!(
                "# {}\n\n{} entries consolidated (cluster {}).\n",
                input.topic_slug,
                input.entries.len(),
                input.cluster_id
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::{MemoryStatus, MemoryType};

    fn entry(id: &str, status: MemoryStatus, file_ref: bool) -> MemoryEntry {
        let sources = if file_ref {
            vec![MemorySource::FileRef {
                agent_id: "a".into(),
                vpath: "p".into(),
                commit_ish: "c".into(),
                blob_id: "b".into(),
                line_range: None,
            }]
        } else {
            vec![MemorySource::TaskTurn {
                task_id: "t".into(),
                turn: 1,
            }]
        };
        MemoryEntry {
            id: id.into(),
            agent_id: "a".into(),
            entry_type: MemoryType::Fact,
            content: "x".into(),
            tags: vec![],
            created_at: "1970-01-01T00:00:00Z".into(),
            task_origin: None,
            is_active: !matches!(status, MemoryStatus::Superseded | MemoryStatus::Forgotten),
            superseded_by: None,
            status,
            supersession_reason: None,
            cluster_id: None,
            sources,
        }
    }

    fn three_valid() -> Vec<MemoryEntry> {
        vec![
            entry("a", MemoryStatus::Active, true),
            entry("b", MemoryStatus::Active, false),
            entry("c", MemoryStatus::Active, false),
        ]
    }

    #[test]
    fn positive_all_five_gates_pass() {
        assert_eq!(
            should_synthesize(&three_valid(), ClusterClassification::Consistent),
            SynthesisGateResult::Pass
        );
    }

    #[test]
    fn gate_a_entries_count() {
        let two = vec![
            entry("a", MemoryStatus::Active, true),
            entry("b", MemoryStatus::Active, true),
        ];
        assert!(matches!(
            should_synthesize(&two, ClusterClassification::Consistent),
            SynthesisGateResult::Fail {
                gate: SynthesisGate::EntriesCount,
                ..
            }
        ));
    }

    #[test]
    fn gate_b_consistent() {
        assert!(matches!(
            should_synthesize(&three_valid(), ClusterClassification::Contested),
            SynthesisGateResult::Fail {
                gate: SynthesisGate::Consistent,
                ..
            }
        ));
    }

    #[test]
    fn gate_c_has_file_ref() {
        let no_fr = vec![
            entry("a", MemoryStatus::Active, false),
            entry("b", MemoryStatus::Active, false),
            entry("c", MemoryStatus::Active, false),
        ];
        assert!(matches!(
            should_synthesize(&no_fr, ClusterClassification::Consistent),
            SynthesisGateResult::Fail {
                gate: SynthesisGate::HasFileRef,
                ..
            }
        ));
    }

    #[test]
    fn gate_d_no_contested() {
        let mut v = three_valid();
        v[1].status = MemoryStatus::Contested;
        assert!(matches!(
            should_synthesize(&v, ClusterClassification::Consistent),
            SynthesisGateResult::Fail {
                gate: SynthesisGate::NoContested,
                ..
            }
        ));
    }

    #[test]
    fn gate_e_no_orphaned() {
        let mut v = three_valid();
        v[2].status = MemoryStatus::Orphaned;
        assert!(matches!(
            should_synthesize(&v, ClusterClassification::Consistent),
            SynthesisGateResult::Fail {
                gate: SynthesisGate::NoOrphaned,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn stub_generates_path_from_slug() {
        let g = StubSynthesisGenerator;
        let s = g
            .generate(&SynthesisInput {
                cluster_id: "cl-pricing-b0c1d2e3".into(),
                topic_slug: "pricing".into(),
                entries: three_valid(),
            })
            .await
            .unwrap();
        assert_eq!(s.path, "syntheses/pricing.md");
        assert!(s.content.contains("cl-pricing-b0c1d2e3"));
    }
}
