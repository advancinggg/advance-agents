//! Runtime-info sections (Tier 1a ②/③ + Tier 1b ⑦/⑧), the Tier-2 ⑭ L4/L5
//! placement, the one-embedding-per-turn memo, recall snippets, real routing
//! telemetry and the per-turn `AssemblyReport` sink.

#[path = "common/mod.rs"]
mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use advance_context_engine::{
    AssemblyReport, AssemblyReportSink, ContextAssemblerImpl, EmbeddingPort, L4TaskSummaryReader,
    L5SynthesisReader, PortError, RuntimeInfoReader, RuntimeInfoView, SynthesisView, TaskHit,
    TaskIndexPort, TaskSummaryView, TurnHit, UnifiedSearchPort, UnifiedSearchResult,
    ROUTING_METHOD_SEARCH,
};
use advance_shared_types::context::{ContextAssembler, LlmMessage};
use async_trait::async_trait;
use common::*;

struct FixtureRuntimeInfo(RuntimeInfoView);
#[async_trait]
impl RuntimeInfoReader for FixtureRuntimeInfo {
    async fn runtime_info(&self, _agent_id: &str) -> Option<RuntimeInfoView> {
        Some(self.0.clone())
    }
}

#[derive(Default)]
struct CapturingSink(Mutex<Vec<AssemblyReport>>);
impl AssemblyReportSink for CapturingSink {
    fn record(&self, report: AssemblyReport) {
        self.0.lock().unwrap().push(report);
    }
}

/// Counts `embed` calls and returns a fixed finite vector.
struct CountingEmbedding(Arc<AtomicUsize>);
#[async_trait]
impl EmbeddingPort for CountingEmbedding {
    async fn embed(&self, _text: &str) -> Result<Vec<f32>, PortError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(vec![1.0, 0.0])
    }
}

struct FixtureSearch;
#[async_trait]
impl UnifiedSearchPort for FixtureSearch {
    async fn search(
        &self,
        _agent_id: &str,
        _query: &str,
        _q: &[f32],
    ) -> Result<UnifiedSearchResult, PortError> {
        Ok(UnifiedSearchResult {
            turns: vec![
                TurnHit {
                    id: "other-task#turn-3".into(),
                    task_id: "other-task".into(),
                    similarity: 0.81,
                    timestamp: SystemTime::UNIX_EPOCH,
                    snippet: Some("User asked to deploy\nthe service".into()),
                    turn: Some(3),
                    retention: None,
                },
                // A turn of the task the message routes to is that task's own
                // history, not another task's: recall leaves it out.
                TurnHit {
                    id: "old-task#turn-1".into(),
                    task_id: "old-task".into(),
                    similarity: 0.95,
                    timestamp: SystemTime::UNIX_EPOCH,
                    snippet: Some("a turn of the routed task".into()),
                    turn: Some(1),
                    retention: None,
                },
            ],
            ..Default::default()
        })
    }
}

struct FixtureTaskIndex(Vec<TaskHit>);
#[async_trait]
impl TaskIndexPort for FixtureTaskIndex {
    async fn top_n_by_similarity(
        &self,
        _agent_id: &str,
        _q: &[f32],
        _n: usize,
    ) -> Result<Vec<TaskHit>, PortError> {
        Ok(self.0.clone())
    }
}

struct FixtureL4(Option<TaskSummaryView>);
#[async_trait]
impl L4TaskSummaryReader for FixtureL4 {
    async fn read_task_summary(
        &self,
        _a: &str,
        _t: &str,
    ) -> Result<Option<TaskSummaryView>, PortError> {
        Ok(self.0.clone())
    }
}

struct FixtureL5(Vec<SynthesisView>);
#[async_trait]
impl L5SynthesisReader for FixtureL5 {
    async fn read_syntheses(&self, _a: &str, _t: &str) -> Result<Vec<SynthesisView>, PortError> {
        Ok(self.0.clone())
    }
}

fn runtime_view() -> RuntimeInfoView {
    RuntimeInfoView {
        runtime_version: "0.1.40".into(),
        agent_kind: Some("root".into()),
        parent_agent: None,
        workspace: Some("ws".into()),
        capabilities: vec!["llm".into(), "memory".into()],
        mode: Some("serve".into()),
        llm_provider: Some("openai".into()),
        llm_model: Some("gpt-4o".into()),
        memory_enabled: true,
        skills_enabled: false,
        embedding_enabled: true,
        ..RuntimeInfoView::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn assembler(
    embedding: Arc<dyn EmbeddingPort>,
    task_index: Arc<dyn TaskIndexPort>,
    search: Arc<dyn UnifiedSearchPort>,
    l4: Arc<dyn L4TaskSummaryReader>,
    l5: Arc<dyn L5SynthesisReader>,
) -> ContextAssemblerImpl {
    ContextAssemblerImpl::new(
        Arc::new(MockCallableInventory::default()),
        Arc::new(MockHostFnInventory::default()),
        Arc::new(NullAgentIdentity),
        Arc::new(NullKnowledgeMap),
        Arc::new(NullAgentTreeSnapshot),
        embedding,
        task_index,
        Arc::new(NullLightLlm),
        search,
        Arc::new(NullEventBus),
        Arc::new(NullSkillSummary),
        Arc::new(NullVectorIndex),
        Arc::new(NullL2Digest),
        Arc::new(NullL3Epoch),
        l4,
        l5,
        Arc::new(NullL6Consolidation),
        Arc::new(NullPromptInjectionHelpers),
        Arc::new(NullDecomposition),
    )
}

fn idx_of(msgs: &[LlmMessage], prefix: &str) -> usize {
    msgs.iter()
        .position(|m| m.content.starts_with(prefix))
        .unwrap_or_else(|| panic!("section {prefix:?} missing"))
}

#[tokio::test]
async fn runtime_sections_land_in_tier1a_and_tier1b() {
    let sink = Arc::new(CapturingSink::default());
    let asm = assembler(
        Arc::new(NullEmbedding),
        Arc::new(NullTaskIndex),
        Arc::new(NullUnifiedSearch),
        Arc::new(NullL4TaskSummary),
        Arc::new(NullL5Synthesis),
    )
    .with_runtime_info(Arc::new(FixtureRuntimeInfo(runtime_view())))
    .with_report_sink(sink.clone());
    let mut ctx = stub_ctx();
    ctx.model = "gpt-4o".into();
    ctx.prompt = "hello".into();

    let res = asm.assemble(ctx).await.unwrap();
    let m = &res.messages;
    let arch = idx_of(m, "# Runtime Architecture");
    let sec = idx_of(m, "# Security Model");
    let state = idx_of(m, "# Runtime State");
    let bp1 = idx_of(m, "<!-- ctx-cache-breakpoint:1b->2 -->");
    assert!(
        arch < sec && sec < state && state < bp1,
        "1a → 1b → breakpoint"
    );
    assert!(m[state].content.contains("- context window: 128000 tokens"));

    let reports = sink.0.lock().unwrap();
    let r = &reports[0];
    assert_eq!(r.model_context_window, 128_000);
    assert_eq!(r.progressive_mode, "wide");
    assert!(!r.degraded);
    let tier_of = |label: &str| {
        r.sections
            .iter()
            .find(|s| s.label == label)
            .map(|s| s.tier.clone())
            .unwrap_or_else(|| panic!("section {label} missing from report"))
    };
    assert_eq!(tier_of("Runtime Architecture"), "1a");
    assert_eq!(tier_of("Security Model"), "1a");
    assert_eq!(tier_of("Runtime State"), "1b");
    assert_eq!(tier_of("Available Tools"), "2");
    assert_eq!(tier_of("user prompt"), "3");
    // Per-section tokens round per message; the tier totals round once per
    // tier — so the section sum is within one token per section of the total.
    let sum: u32 = r.sections.iter().map(|s| s.tokens).sum();
    let total = r.tier1a_tokens + r.tier1b_tokens + r.tier2_tokens + r.tier3_tokens;
    assert!(
        sum >= total && sum - total <= r.sections.len() as u32,
        "per-section tokens ({sum}) track the tier totals ({total})"
    );
    assert_eq!(r.used_tokens + r.remaining_tokens, r.budget_tokens);
}

#[tokio::test]
async fn no_runtime_info_omits_all_three_sections() {
    let asm = build_assembler_with_empty_inventories();
    let res = asm.assemble(stub_ctx()).await.unwrap();
    assert!(!res.messages.iter().any(|m| {
        m.content.starts_with("# Runtime Architecture")
            || m.content.starts_with("# Security Model")
            || m.content.starts_with("# Runtime State")
    }));
}

#[tokio::test]
async fn l4_summary_and_l5_briefs_render_in_tier2() {
    let asm = assembler(
        Arc::new(NullEmbedding),
        Arc::new(NullTaskIndex),
        Arc::new(NullUnifiedSearch),
        Arc::new(FixtureL4(Some(TaskSummaryView {
            task_id: "t".into(),
            summary: "the task brief".into(),
            full_summary: None,
        }))),
        Arc::new(FixtureL5(vec![
            SynthesisView {
                task_id: "a".into(),
                body: "brief a".into(),
            },
            SynthesisView {
                task_id: "b".into(),
                body: "   ".into(),
            },
            SynthesisView {
                task_id: "c".into(),
                body: "brief c".into(),
            },
        ])),
    );
    let mut ctx = stub_ctx();
    ctx.task_id = Some("t".into());
    ctx.prompt = "go".into();
    let res = asm.assemble(ctx).await.unwrap();
    let m = &res.messages;
    let bp1 = idx_of(m, "<!-- ctx-cache-breakpoint:1b->2 -->");
    let bp2 = idx_of(m, "<!-- ctx-cache-breakpoint:2->3 -->");
    let ts = idx_of(m, "# Task Summary");
    let syn = idx_of(m, "# Task Syntheses");
    assert!(bp1 < ts && ts < syn && syn < bp2, "L4/L5 sit in Tier 2");
    assert!(m[syn].content.contains("brief a") && m[syn].content.contains("brief c"));
    assert!(res.tier_token_counts.tier2 > 0);
}

#[tokio::test]
async fn prompt_is_embedded_once_and_recall_carries_snippets() {
    let calls = Arc::new(AtomicUsize::new(0));
    let sink = Arc::new(CapturingSink::default());
    let asm = assembler(
        Arc::new(CountingEmbedding(calls.clone())),
        Arc::new(FixtureTaskIndex(vec![TaskHit {
            task_id: "old-task".into(),
            similarity: 0.9,
            last_turn_at: None,
            snippet: None,
        }])),
        Arc::new(FixtureSearch),
        Arc::new(NullL4TaskSummary),
        Arc::new(NullL5Synthesis),
    )
    .with_report_sink(sink.clone());
    let mut ctx = stub_ctx();
    ctx.prompt = "deploy it again".into();

    let res = asm.assemble(ctx).await.unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "L1 + recall + routing share ONE query embedding"
    );
    // Another task's turn is ⑯ history (PRD §11.3.2), after the 2→3 breakpoint; an
    // unscored one loads as its digest.
    let bp2 = idx_of(&res.messages, "<!-- ctx-cache-breakpoint:2->3 -->");
    let related_at = idx_of(&res.messages, "# Related Turns");
    let related = &res.messages[related_at];
    assert!(bp2 < related_at, "other tasks' turns sit in Tier 3");
    assert!(
        related
            .content
            .contains("- other-task#turn-3 (0.810) — User asked to deploy the service"),
        "snippet rendered single-line: {}",
        related.content
    );
    assert!(!res
        .messages
        .iter()
        .any(|m| m.content.contains("a turn of the routed task")));
    // Contents and memories are all ⑮ holds: with none, no section.
    assert!(!res
        .messages
        .iter()
        .any(|m| m.content.starts_with("# Recalled Context")));
    // Routing: the task index matched above threshold → existing task, real
    // confidence + method, and the turn runs in it.
    assert!(!res.is_new_task);
    assert_eq!(res.task_id.as_deref(), Some("old-task"));
    assert_eq!(res.routing_method, ROUTING_METHOD_SEARCH);
    assert!((res.routing_confidence - 0.9).abs() < 1e-6);

    let reports = sink.0.lock().unwrap();
    assert!(reports[0].recall.attempted);
    assert_eq!(reports[0].recall.turns, 1);
    assert_eq!(reports[0].history.related_turn_digests, 1);
    assert_eq!(reports[0].history.related_turns, 0);
    assert!((reports[0].routing_confidence - 0.9).abs() < 1e-6);
}

#[tokio::test]
async fn blank_prompt_skips_embedding_and_routing() {
    let calls = Arc::new(AtomicUsize::new(0));
    let asm = assembler(
        Arc::new(CountingEmbedding(calls.clone())),
        Arc::new(NullTaskIndex),
        Arc::new(FixtureSearch),
        Arc::new(NullL4TaskSummary),
        Arc::new(NullL5Synthesis),
    );
    let mut ctx = stub_ctx();
    ctx.prompt = "   ".into();
    let res = asm.assemble(ctx).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(res.is_new_task);
    assert_eq!(res.routing_confidence, 0.0);
    assert!(!res.messages.iter().any(|m| {
        m.content.starts_with("# Recalled Context") || m.content.starts_with("# Related Turns")
    }));
    // No routing ran: the turn stays in the agent's default partition.
    assert_eq!(res.task_id, None);
}

#[tokio::test]
async fn l0_compression_applies_to_turn_buffer_history() {
    let sink = Arc::new(CapturingSink::default());
    let asm = assembler(
        Arc::new(NullEmbedding),
        Arc::new(NullTaskIndex),
        Arc::new(NullUnifiedSearch),
        Arc::new(NullL4TaskSummary),
        Arc::new(NullL5Synthesis),
    )
    .with_report_sink(sink.clone());
    let mut ctx = stub_ctx();
    ctx.model = "claude-3-5-sonnet".into();
    ctx.prompt = "next".into();
    ctx.turn_buffer = vec![
        LlmMessage {
            role: "user".into(),
            content: "q".into(),
        },
        LlmMessage {
            role: "tool".into(),
            content: "fs.read a.rs".into(),
        },
        LlmMessage {
            role: "tool".into(),
            content: "fs.read a.rs".into(),
        },
        LlmMessage {
            role: "assistant".into(),
            content: "Read it.".into(),
        },
    ];
    let res = asm.assemble(ctx).await.unwrap();
    let reads = res
        .messages
        .iter()
        .filter(|m| m.content == "fs.read a.rs")
        .count();
    assert_eq!(reads, 1, "the superseded duplicate read is dropped");
    let r = &sink.0.lock().unwrap()[0];
    assert_eq!(r.history.turn_buffer_in, 4);
    assert_eq!(r.history.l0_compressed, 1);
    assert_eq!(r.history.turn_buffer_kept, 3);
}

#[tokio::test]
async fn model_window_override_wins_over_table() {
    let sink = Arc::new(CapturingSink::default());
    let asm = assembler(
        Arc::new(NullEmbedding),
        Arc::new(NullTaskIndex),
        Arc::new(NullUnifiedSearch),
        Arc::new(NullL4TaskSummary),
        Arc::new(NullL5Synthesis),
    )
    .with_model_context_window(Some(32_000))
    .with_report_sink(sink.clone());
    let mut ctx = stub_ctx();
    ctx.model = "gpt-4o".into();
    asm.assemble(ctx).await.unwrap();
    assert_eq!(sink.0.lock().unwrap()[0].model_context_window, 32_000);
}

/// MODULE-010 D5 (PRD §11.3.5 `model_limit = llm_gateway.get_context_window()`): the budget
/// is the window of the model the agent chats on, read at every assembly. The entry's own
/// figure wins over the family table; with no figure the family table answers for THAT
/// model; with no chat entry the assembly context's model is used; Tier 1b ⑦ and the report
/// name the entry and model.
#[tokio::test]
async fn the_budget_is_the_window_of_the_model_the_agent_chats_on() {
    use advance_context_engine::{ChatModelWindow, WindowSource};
    let chat: Arc<Mutex<Option<ChatModelWindow>>> = Arc::new(Mutex::new(Some(ChatModelWindow {
        provider_id: "along".into(),
        model: "deepseek-ai/DeepSeek-V4.1-Flash-1017".into(),
        declared: Some((1_048_576, WindowSource::Provider)),
    })));
    let source = {
        let chat = chat.clone();
        Arc::new(move || chat.lock().unwrap().clone())
    };
    let sink = Arc::new(CapturingSink::default());
    let asm = assembler(
        Arc::new(NullEmbedding),
        Arc::new(NullTaskIndex),
        Arc::new(NullUnifiedSearch),
        Arc::new(NullL4TaskSummary),
        Arc::new(NullL5Synthesis),
    )
    .with_runtime_info(Arc::new(FixtureRuntimeInfo(runtime_view())))
    .with_chat_model_source(source)
    .with_report_sink(sink.clone());
    let run = |model: &str| {
        let mut ctx = stub_ctx();
        ctx.model = model.into();
        ctx
    };

    // 1. The entry's declared window: 1 048 576, reserve capped at 30 000.
    let out = asm.assemble(run("stub-model")).await.unwrap();
    let state = &out.messages[idx_of(&out.messages, "# Runtime State")].content;
    assert!(
        state.contains("- llm: along / deepseek-ai/DeepSeek-V4.1-Flash-1017"),
        "{state}"
    );
    assert!(
        state.contains("- context window: 1048576 tokens (prompt budget 1018576)"),
        "{state}"
    );
    {
        let reports = sink.0.lock().unwrap();
        let r = reports.last().unwrap();
        assert_eq!(r.model, "deepseek-ai/DeepSeek-V4.1-Flash-1017");
        assert_eq!(r.model_provider.as_deref(), Some("along"));
        assert_eq!(r.model_context_window, 1_048_576);
        assert_eq!(r.response_reserve, 30_000);
        assert_eq!(r.budget_tokens, 1_018_576);
        assert_eq!(r.model_window_source, "provider");
        assert_eq!(r.progressive_mode, "wide");
    }

    // 2. No figure: the family table for the CHAT model, not for the context's model.
    *chat.lock().unwrap() = Some(ChatModelWindow {
        provider_id: "openai".into(),
        model: "claude-sonnet-4".into(),
        declared: None,
    });
    asm.assemble(run("stub-model")).await.unwrap();
    {
        let reports = sink.0.lock().unwrap();
        let r = reports.last().unwrap();
        assert_eq!(
            (
                r.model.as_str(),
                r.model_context_window,
                r.model_window_source.as_str()
            ),
            ("claude-sonnet-4", 200_000, "family")
        );
    }

    // 3. No chat entry yet: the context's model; unknown to the table → fail-safe-small.
    *chat.lock().unwrap() = None;
    let out = asm.assemble(run("stub-model")).await.unwrap();
    let state = &out.messages[idx_of(&out.messages, "# Runtime State")].content;
    assert!(
        state.contains("- llm: openai / gpt-4o"),
        "the wiring's own ⑦: {state}"
    );
    {
        let reports = sink.0.lock().unwrap();
        let r = reports.last().unwrap();
        assert_eq!(r.model, "stub-model");
        assert_eq!(r.model_provider, None);
        assert_eq!(r.model_context_window, 8_192);
        assert_eq!(r.model_window_source, "fallback");
    }

    // 4. The composition root's fixed window still wins over every source.
    *chat.lock().unwrap() = Some(ChatModelWindow {
        provider_id: "along".into(),
        model: "deepseek-ai/DeepSeek-V4.1-Flash-1017".into(),
        declared: Some((1_048_576, WindowSource::Provider)),
    });
    let fixed_sink = Arc::new(CapturingSink::default());
    let fixed_chat = chat.clone();
    let fixed = assembler(
        Arc::new(NullEmbedding),
        Arc::new(NullTaskIndex),
        Arc::new(NullUnifiedSearch),
        Arc::new(NullL4TaskSummary),
        Arc::new(NullL5Synthesis),
    )
    .with_chat_model_source(Arc::new(move || fixed_chat.lock().unwrap().clone()))
    .with_model_context_window(Some(32_000))
    .with_report_sink(fixed_sink.clone());
    fixed.assemble(run("stub-model")).await.unwrap();
    let reports = fixed_sink.0.lock().unwrap();
    let r = reports.last().unwrap();
    assert_eq!(
        (r.model_context_window, r.model_window_source.as_str()),
        (32_000, "override")
    );
}

#[tokio::test]
async fn runtime_sections_render_extended_architecture_and_state_fields() {
    let mut view = runtime_view();
    view.skills_enabled = true;
    view.mcp_enabled = true;
    view.capabilities.push("messaging".into());
    view.capability_preset = Some("supervised".into());
    view.active_grants = vec!["fs:workspace".into(), "mcp:github".into()];
    view.execution_mode = Some("normal".into());
    view.auto_safety_limits = Some("max_rounds=15, max_cost_usd=2.50".into());
    view.message_targets = vec!["agent:research".into()];
    view.timezone = Some("UTC".into());
    view.secret_placeholders = vec!["openai-api-key".into(), "{github-token}".into()];

    let asm = assembler(
        Arc::new(NullEmbedding),
        Arc::new(NullTaskIndex),
        Arc::new(NullUnifiedSearch),
        Arc::new(NullL4TaskSummary),
        Arc::new(NullL5Synthesis),
    )
    .with_runtime_info(Arc::new(FixtureRuntimeInfo(view)));

    let res = asm.assemble(stub_ctx()).await.unwrap();
    let arch = &res.messages[idx_of(&res.messages, "# Runtime Architecture")].content;
    assert!(arch.contains("- skill loading: progressive"), "{arch}");
    assert!(arch.contains("- mcp: enabled"), "{arch}");
    assert!(arch.contains("- messaging: capability-gated"), "{arch}");

    let state = &res.messages[idx_of(&res.messages, "# Runtime State")].content;
    assert!(state.contains("- execution mode: normal"), "{state}");
    assert!(
        state.contains("- auto safety limits: max_rounds=15, max_cost_usd=2.50"),
        "{state}"
    );
    assert!(state.contains("- timezone: UTC"), "{state}");
    assert!(state.contains("- capability preset: supervised"), "{state}");
    assert!(
        state.contains("- active grants: fs:workspace, mcp:github"),
        "{state}"
    );
    assert!(
        state.contains("- message targets: agent:research"),
        "{state}"
    );
    assert!(
        state.contains("- secret placeholders: {github-token}, {openai-api-key}"),
        "{state}"
    );
}

#[tokio::test]
async fn l4_task_summary_switches_between_full_and_brief_by_remaining_budget() {
    let l4 = Arc::new(FixtureL4(Some(TaskSummaryView {
        task_id: "t-mode".into(),
        summary: "Compact brief only.".into(),
        full_summary: Some(
            "Compact brief only.\n\nCurrent state: implementing partition\n\nKey decisions:\n- [turn 2] Use 40/35/25 split"
                .into(),
        ),
    })));
    let make = |window: usize| {
        assembler(
            Arc::new(NullEmbedding),
            Arc::new(NullTaskIndex),
            Arc::new(NullUnifiedSearch),
            l4.clone(),
            Arc::new(NullL5Synthesis),
        )
        .with_model_context_window(Some(window))
    };
    let mut ctx = stub_ctx();
    ctx.task_id = Some("t-mode".into());

    // Wide/Medium window -> full_summary rendered.
    let wide = make(100_000).assemble(ctx.clone()).await.unwrap();
    let wide_sec = &wide.messages[idx_of(&wide.messages, "# Task Summary")].content;
    assert!(
        wide_sec.contains("Current state: implementing partition"),
        "{wide_sec}"
    );
    assert!(wide_sec.contains("Use 40/35/25 split"), "{wide_sec}");

    // Compact window (9_000 -> remaining ~7_600, in 5_000..10_000) -> brief only.
    let compact = make(9_000).assemble(ctx).await.unwrap();
    let compact_sec = &compact.messages[idx_of(&compact.messages, "# Task Summary")].content;
    assert!(compact_sec.contains("Compact brief only."), "{compact_sec}");
    assert!(
        !compact_sec.contains("Current state: implementing partition"),
        "{compact_sec}"
    );
}

#[tokio::test]
async fn recall_bounds_cap_compact_to_two_per_source_and_omit_in_extreme() {
    use advance_context_engine::{ContentHit, MemoryHit};
    struct RichRecallSearch;
    #[async_trait]
    impl UnifiedSearchPort for RichRecallSearch {
        async fn search(
            &self,
            _agent_id: &str,
            _query: &str,
            _q: &[f32],
        ) -> Result<UnifiedSearchResult, PortError> {
            Ok(UnifiedSearchResult {
                contents: (1..=4)
                    .map(|i| ContentHit {
                        id: format!("src/mod_{i}.rs"),
                        adjusted_score: 0.95 - (i as f32 * 0.02),
                        snippet: Some(format!("pub fn item_{i}() {{}}")),
                    })
                    .collect(),
                memories: (1..=4)
                    .map(|i| MemoryHit {
                        id: format!("mem-{i}"),
                        adjusted_score: 0.94 - (i as f32 * 0.02),
                        snippet: Some(format!("remembered fact {i}")),
                    })
                    .collect(),
                ..Default::default()
            })
        }
    }

    let make = |window: usize| {
        let calls = Arc::new(AtomicUsize::new(0));
        assembler(
            Arc::new(CountingEmbedding(calls)),
            Arc::new(NullTaskIndex),
            Arc::new(RichRecallSearch),
            Arc::new(NullL4TaskSummary),
            Arc::new(NullL5Synthesis),
        )
        .with_model_context_window(Some(window))
    };

    // Compact mode (9_000 window -> remaining ~7_600, in 5_000..10_000): at most 2 per source.
    let mut ctx = stub_ctx();
    ctx.prompt = "check modules".into();
    let compact = make(9_000).assemble(ctx.clone()).await.unwrap();
    let recalled = &compact.messages[idx_of(&compact.messages, "# Recalled Context")].content;
    assert!(recalled.contains("src/mod_1.rs"), "{recalled}");
    assert!(recalled.contains("src/mod_2.rs"), "{recalled}");
    assert!(
        !recalled.contains("src/mod_3.rs"),
        "Compact mode caps content hits at 2: {recalled}"
    );
    assert!(recalled.contains("mem-1"), "{recalled}");
    assert!(recalled.contains("mem-2"), "{recalled}");
    assert!(
        !recalled.contains("mem-3"),
        "Compact mode caps memory hits at 2: {recalled}"
    );

    // Extreme mode (4_096 window -> remaining < 5_000): ⑮ Recalled Context omitted entirely.
    let extreme = make(4_096).assemble(ctx).await.unwrap();
    assert!(
        !extreme
            .messages
            .iter()
            .any(|m| m.content.starts_with("# Recalled Context")),
        "Extreme mode must omit # Recalled Context"
    );
}
