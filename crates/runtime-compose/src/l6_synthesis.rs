//! Production `SynthesisGenerator` adapter for L6 topic and completed-task syntheses
//! (`PRD §11.3.3`).
//!
//! Bridges `cap_memory::l6::SynthesisGenerator` to `cap_llm::LlmGatewayInternal::chat`
//! on the agent's own chat route and model, keeping `cap-memory` free of any `cap-llm`
//! dependency. Each synthesis call is bounded in input size, output tokens, and wall-clock
//! duration; a failed or empty model response returns `Err(...)` so `L6Runnable` skips that
//! synthesis without aborting the Step 3a consolidation writes.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use cap_llm::{ChatMessage, ChatParams, ChatRole, LlmGatewayInternal};
use cap_memory::l6::{
    render_task_synthesis_markdown, render_topic_synthesis_markdown, task_synthesis_path,
    Synthesis, SynthesisGenerator, SynthesisInput, TaskSynthesisInput, TaskSynthesisOutput,
};

const MAX_PROMPT_ENTRIES: usize = 16;
const MAX_ENTRY_BYTES: usize = 512;
const MAX_FINDINGS: usize = 16;
const MAX_DECISIONS: usize = 12;
const SYNTHESIS_MAX_TOKENS: u32 = 768;
const MAX_BODY_BYTES: usize = 4096;
const SYNTHESIS_CALL_TIMEOUT: Duration = Duration::from_secs(45);

/// Production LLM-backed L6 synthesis generator.
pub struct LlmSynthesisGenerator {
    gateway: Arc<dyn LlmGatewayInternal + Send + Sync>,
    model: Option<String>,
}

impl LlmSynthesisGenerator {
    pub fn new(gateway: Arc<dyn LlmGatewayInternal + Send + Sync>, model: Option<String>) -> Self {
        Self { gateway, model }
    }

    fn build_topic_prompt(input: &SynthesisInput) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "Topic slug: `{}` (cluster `{}`).\nEntries to synthesize ({} shown):\n",
            input.topic_slug,
            input.cluster_id,
            input.entries.len().min(MAX_PROMPT_ENTRIES)
        ));
        for e in input.entries.iter().take(MAX_PROMPT_ENTRIES) {
            s.push_str(&format!(
                "- [{}] {}\n",
                e.id,
                bounded_str(&e.content, MAX_ENTRY_BYTES)
            ));
        }
        s.push_str(
            "\nWrite a concise Markdown synthesis (around 150-300 tokens, no YAML frontmatter) \
             that unifies the durable facts above in their original language. Use a short `# ` \
             heading and bullet points or tight paragraphs. Do not invent facts.",
        );
        s
    }

    fn build_task_prompt(input: &TaskSynthesisInput) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "Completed task `{}` — title: {}\nBrief:\n{}\n",
            input.task_id,
            bounded_str(&input.title, 200),
            bounded_str(&input.brief, 1536)
        ));
        if !input.key_decisions.is_empty() {
            s.push_str("\nKey decisions:\n");
            for d in input.key_decisions.iter().take(MAX_DECISIONS) {
                s.push_str(&format!("- {}\n", bounded_str(d, MAX_ENTRY_BYTES)));
            }
        }
        s.push_str("\nFindings:\n");
        for f in input.findings.iter().take(MAX_FINDINGS) {
            s.push_str(&format!("- {}\n", bounded_str(f, MAX_ENTRY_BYTES)));
        }
        s.push_str(
            "\nWrite a concise Markdown task synthesis (around 150-300 tokens, no YAML frontmatter) \
             capturing the outcome, decisions, and reusable findings in the task's language.",
        );
        s
    }

    async fn ask_markdown(
        &self,
        system_prompt: &str,
        user_prompt: String,
    ) -> Result<String, String> {
        let messages = vec![
            ChatMessage::new(ChatRole::System, system_prompt.to_string()),
            ChatMessage {
                role: ChatRole::User,
                content: user_prompt,
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
        ];
        let params = ChatParams {
            model: self.model.clone(),
            temperature: Some(0.0),
            max_tokens: Some(SYNTHESIS_MAX_TOKENS),
            ..Default::default()
        };
        let resp =
            tokio::time::timeout(SYNTHESIS_CALL_TIMEOUT, self.gateway.chat(messages, params))
                .await
                .map_err(|_| "synthesis call timed out".to_string())?
                .map_err(|e| format!("chat: {}", e.variant_name()))?;
        let cleaned = strip_markdown_fence_and_frontmatter(&resp.text);
        if cleaned.is_empty() {
            return Err("empty synthesis body".to_string());
        }
        Ok(bounded_str(&cleaned, MAX_BODY_BYTES))
    }
}

fn bounded_str(s: &str, budget: usize) -> String {
    if s.len() <= budget {
        return s.to_string();
    }
    let mut end = budget;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_string();
    out.push('…');
    out
}

fn strip_markdown_fence_and_frontmatter(raw: &str) -> String {
    let mut t = raw.trim();
    if let Some(rest) = t
        .strip_prefix("```markdown")
        .or_else(|| t.strip_prefix("```md"))
        .or_else(|| t.strip_prefix("```"))
    {
        if let Some(inner) = rest.strip_suffix("```") {
            t = inner.trim();
        }
    }
    // Strip accidental model-emitted YAML frontmatter so our deterministic frontmatter is sole.
    if let Some(after_open) = t.strip_prefix("---\n") {
        if let Some(end_idx) = after_open.find("\n---\n") {
            t = after_open[end_idx + 5..].trim();
        }
    }
    t.to_string()
}

fn first_summary_line(markdown: &str, fallback: &str) -> String {
    for line in markdown.lines() {
        let trimmed = line
            .trim()
            .trim_start_matches('#')
            .trim_start_matches('-')
            .trim();
        if !trimmed.is_empty() {
            return bounded_str(trimmed, 200);
        }
    }
    bounded_str(fallback.trim(), 200)
}

#[async_trait]
impl SynthesisGenerator for LlmSynthesisGenerator {
    async fn generate(&self, input: &SynthesisInput) -> Result<Synthesis, String> {
        let body = self
            .ask_markdown(
                "You synthesize consolidated agent memory entries into concise, accurate Markdown notes without YAML frontmatter.",
                Self::build_topic_prompt(input),
            )
            .await?;
        let generated_at = cap_memory::clock_now_rfc3339_z(&cap_memory::SystemClock);
        let source_entries: Vec<String> = input.entries.iter().map(|e| e.id.clone()).collect();
        let content = render_topic_synthesis_markdown(
            &input.topic_slug,
            &generated_at,
            &source_entries,
            &body,
        );
        Ok(Synthesis {
            path: format!("syntheses/{}.md", input.topic_slug),
            content,
        })
    }

    async fn generate_task(
        &self,
        input: &TaskSynthesisInput,
    ) -> Result<Option<TaskSynthesisOutput>, String> {
        let body = self
            .ask_markdown(
                "You synthesize completed task outcomes and findings into concise, accurate Markdown notes without YAML frontmatter.",
                Self::build_task_prompt(input),
            )
            .await?;
        let generated_at = if input.generated_at.is_empty() {
            let _ = SystemTime::UNIX_EPOCH;
            cap_memory::clock_now_rfc3339_z(&cap_memory::SystemClock)
        } else {
            input.generated_at.clone()
        };
        let path = task_synthesis_path(&input.task_id, &input.title);
        let summary = first_summary_line(&body, &input.brief);
        let content = render_task_synthesis_markdown(
            &input.task_id,
            &input.title,
            &generated_at,
            &input.derived_topics,
            input.findings.len(),
            &body,
        );
        Ok(Some(TaskSynthesisOutput {
            task_id: input.task_id.clone(),
            path,
            summary,
            content,
            generated_at,
            derived_topics: input.derived_topics.clone(),
            has_handed_over: input.has_handed_over,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cap_llm::{ChatDelta, ChatResponse, LlmError};
    use cap_memory::knowledge::{MemoryEntry, MemorySource, MemoryStatus, MemoryType};

    struct FakeGw(Result<String, LlmError>);

    #[async_trait]
    impl LlmGatewayInternal for FakeGw {
        async fn embed(&self, _text: &str) -> Result<Vec<f32>, LlmError> {
            Ok(vec![])
        }
        async fn chat(
            &self,
            _messages: Vec<ChatMessage>,
            _params: ChatParams,
        ) -> Result<ChatResponse, LlmError> {
            match &self.0 {
                Ok(t) => Ok(ChatResponse {
                    text: t.clone(),
                    model: "m".into(),
                    input_tokens: 10,
                    output_tokens: 20,
                    finish_reason: "stop".into(),
                    parsed_output: None,
                    tool_calls: Vec::new(),
                }),
                Err(e) => Err(e.clone()),
            }
        }
        async fn stream(
            &self,
            _messages: Vec<ChatMessage>,
            _params: ChatParams,
        ) -> Result<
            Box<dyn futures_core::Stream<Item = Result<ChatDelta, LlmError>> + Send + Unpin>,
            LlmError,
        > {
            Err(LlmError::ProviderError(
                "stream unused in l6 synthesis tests".into(),
            ))
        }
    }

    fn sample_entry(id: &str) -> MemoryEntry {
        MemoryEntry {
            id: id.into(),
            agent_id: "root".into(),
            entry_type: MemoryType::Fact,
            content: "Tiered SaaS plan costs 49 USD monthly".into(),
            tags: vec!["pricing".into()],
            created_at: "2026-12-06T00:00:00Z".into(),
            task_origin: None,
            is_active: true,
            superseded_by: None,
            status: MemoryStatus::Active,
            supersession_reason: None,
            cluster_id: None,
            sources: vec![MemorySource::FileRef {
                agent_id: "root".into(),
                vpath: "notes/pricing.md".into(),
                commit_ish: "working-tree".into(),
                blob_id: "abc".into(),
                line_range: None,
            }],
        }
    }

    #[tokio::test]
    async fn topic_and_task_syntheses_include_frontmatter_and_strip_fences() {
        let gen = LlmSynthesisGenerator::new(
            Arc::new(FakeGw(Ok(
                "```markdown\n# SaaS Pricing\n\n- Plan is 49 USD/month.\n```".into(),
            ))),
            None,
        );
        let synth = gen
            .generate(&SynthesisInput {
                cluster_id: "cl-pricing-12345678".into(),
                topic_slug: "pricing".into(),
                entries: vec![sample_entry("e1"), sample_entry("e2"), sample_entry("e3")],
            })
            .await
            .unwrap();
        assert_eq!(synth.path, "syntheses/pricing.md");
        assert!(synth.content.starts_with("---\ntopic: \"pricing\"\n"));
        assert!(synth.content.contains("source_entries:\n  - \"e1\""));
        assert!(synth.content.contains("# SaaS Pricing"));
        assert!(!synth.content.contains("```"));

        let task_out = gen
            .generate_task(&TaskSynthesisInput {
                task_id: "task-20261206-abcd1234".into(),
                title: "Pricing Audit".into(),
                brief: "Detailed pricing review across competitors.".repeat(10),
                key_decisions: vec!["Keep monthly tier at 49 USD".into()],
                findings: vec!["F1".into(), "F2".into(), "F3".into()],
                generated_at: "2026-12-06T01:00:00Z".into(),
                derived_topics: vec!["pricing".into()],
                has_handed_over: false,
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            task_out.path,
            "syntheses/task-20261206-abcd1234-pricing-audit.md"
        );
        assert!(task_out.content.contains("kind: task-synthesis"));
        assert!(task_out.content.contains("source_findings: 3"));
    }

    #[tokio::test]
    async fn transport_failure_returns_err_without_panicking() {
        let gen = LlmSynthesisGenerator::new(
            Arc::new(FakeGw(Err(LlmError::ProviderError("boom".into())))),
            None,
        );
        let err = gen
            .generate(&SynthesisInput {
                cluster_id: "cl-pricing-12345678".into(),
                topic_slug: "pricing".into(),
                entries: vec![sample_entry("e1"), sample_entry("e2"), sample_entry("e3")],
            })
            .await
            .expect_err("must surface Err so L6Runnable skips cleanly");
        assert!(err.contains("provider-error"), "{err}");
    }
}
