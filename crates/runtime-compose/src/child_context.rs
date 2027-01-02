//! Per-child context assembly + turn-end memory wiring.
//!
//! The root loop is built in `daemon::try_spawn_agent_loop`. Child serve loops
//! used to keep the walking-skeleton [`MinimalContextAssembler`] + trace-only
//! post-processor, so a child's `generate` never saw a layered prompt and its
//! turns never wrote embeddings. This module is the same production path,
//! keyed on the child's bare/colon pair and workspace.

use std::path::Path;
use std::sync::Arc;

use advance_context_engine::DecompositionReader;
use advance_runtime::callable_registry::CallableRegistry;
use advance_runtime::circuit_breaker::CircuitBreakerBus;
use advance_runtime::host_registry::HostRegistry;
use advance_scheduler::agent_loop::AgentLoopDriverImpl;
use advance_shared_types::agent_tree::AgentTreeSnapshot;
use advance_shared_types::context::ContextAssembler;
use advance_shared_types::traits::{
    CallableInventoryReader, EventBusEmit, GrantCheck, ToolsGrantReader,
};
use advance_shared_types::turn_attribution::TurnCostAttributionReadPort;
use cap_fs::MetaMaintainer;
use cap_lifecycle::DefaultDecompositionStore;
use cap_llm::{resolve_provider_and_model, LlmGateway, VlmExtractor};
use cap_memory::MemoryStore;
use cap_tools::ToolRegistry;

use crate::agent_loop::PublishingContextAssembler;
use crate::api::log_keys;
use crate::callables::CatalogHostFnInventory;
use crate::compose_log::LogHandle;
use crate::context_inspect::ContextSnapshotStore;
use crate::context_wiring::{AgentEmbedding, GatewayLightLlm, PackSkillSummaryReader};

/// Shared production deps late-bound onto [`crate::perchild_daemon::PerChildLoopManager`]
/// after the LLM gateway exists and before any child loop is served.
pub struct ChildContextDeps {
    pub context_store: Arc<ContextSnapshotStore>,
    pub gateway: Arc<LlmGateway>,
    pub memory_store: Option<Arc<MemoryStore>>,
    pub memory_index: Option<Arc<dyn cap_memory::SqliteIndex + Send + Sync>>,
    /// The home's L6 runs and cursors (`None`: the child's L6 runs alone, with cursors kept
    /// in memory).
    pub l6: Option<crate::l6_wiring::L6Home>,
    pub agent_tree: Option<Arc<dyn AgentTreeSnapshot>>,
    pub decomposition: Option<Arc<DefaultDecompositionStore>>,
    pub pack_runtime: Option<Arc<crate::pack_runtime::PackRuntime>>,
    pub tool_registry: Option<Arc<dyn ToolRegistry>>,
    pub tools_grant_reader: Option<Arc<dyn ToolsGrantReader>>,
    pub web_grant: Option<Arc<dyn GrantCheck>>,
    pub mcp: Option<Arc<crate::mcp_wiring::McpRuntime>>,
    pub event_bus: Arc<dyn EventBusEmit>,
    pub event_bus_ss: Arc<dyn EventBusEmit + Send + Sync>,
    pub git_queue: Option<Arc<dyn advance_git::GitCommitQueue>>,
    pub vlm: Option<Arc<dyn VlmExtractor>>,
    pub meta_maintainer: Option<Arc<MetaMaintainer>>,
    pub host_registry: Arc<dyn HostRegistry>,
    pub callable_registry: Arc<dyn CallableRegistry>,
    pub callable_dispatcher: Option<Arc<crate::callables::CallableDispatcher>>,
    pub grant_check: Arc<dyn GrantCheck>,
    pub grant_store: Option<Arc<cap_grant::GrantStore>>,
    pub repetition_guard: Option<Arc<advance_run_manager::RepetitionGuard>>,
    pub breaker: Arc<dyn CircuitBreakerBus>,
    pub turn_cost: Option<Arc<dyn TurnCostAttributionReadPort>>,
    pub assembler_model: String,
    pub llm_provider: Option<String>,
    pub runtime_version: String,
    pub context_loading: advance_runtime::config::ContextLoadingConfig,
    pub run_budget: advance_runtime::config::RunBudgetConfig,
    pub secret_dependencies: std::collections::HashMap<String, Vec<String>>,
    pub reply_registry: Option<Arc<crate::reply::ReplyRegistry>>,
    /// Root Home Vault workspace directory (`<home>`, holding `.advance/timezone.json`).
    pub home_root: Option<std::path::PathBuf>,
    pub log: LogHandle,
}

fn has_cap(caps: &[String], name: &str) -> bool {
    caps.iter().any(|c| c == name)
}

/// Attach the production assembler + (when the child declared `memory`) the
/// live post-processor to a child serve loop. No-ops only if construction
/// cannot proceed; the driver is always returned.
pub fn attach_child_context(
    mut driver: AgentLoopDriverImpl,
    deps: &ChildContextDeps,
    cap_agent_id: &str,
    msg_agent_id: &str,
    workspace: &Path,
    declared_caps: &[String],
) -> AgentLoopDriverImpl {
    let child_memory = has_cap(declared_caps, "memory")
        .then(|| deps.memory_store.clone())
        .flatten();
    let (post_processor, child_index) = crate::daemon::build_live_post_processor(
        child_memory.as_ref(),
        Some(&deps.gateway),
        workspace,
        deps.event_bus_ss.clone(),
        cap_agent_id,
        deps.git_queue.clone(),
        deps.vlm.clone(),
        deps.agent_tree.clone(),
        &deps.log,
        deps.memory_index.clone(),
        deps.meta_maintainer.clone(),
        deps.l6.as_ref(),
        deps.reply_registry
            .clone()
            .map(|r| r as Arc<dyn cap_memory::TurnSettlementSource>),
    );
    driver = driver.with_post_processor(post_processor);

    // The alias group `{cap_agent_id, msg_agent_id}` of the context store is registered
    // by the serve once the child's loop is retained (`PerChildLoopManager`), so a child
    // that is never served — refused, or terminated while it was being served — leaves
    // none behind.

    let agent_tree: Arc<dyn AgentTreeSnapshot> = match deps.agent_tree.clone() {
        Some(t) => t,
        None => Arc::new(crate::context_wiring::EmptyAgentTree),
    };
    let decomposition: Arc<dyn DecompositionReader> = match deps.decomposition.clone() {
        Some(store) => Arc::new(crate::context_wiring::CapDecompositionReader::new(
            store,
            vec![cap_agent_id.to_string(), msg_agent_id.to_string()],
        )),
        None => Arc::new(crate::context_wiring::EmptyDecomposition),
    };

    let wasm_entries = if let Some(reg) = deps.tool_registry.as_ref() {
        let listed = list_tools_blocking(reg);
        let allow = deps
            .tools_grant_reader
            .as_ref()
            .and_then(|r| r.tool_allowlist(cap_agent_id));
        cap_tools::web::project_callable_tool_entries(
            listed,
            allow.as_deref(),
            deps.web_grant.as_deref(),
            cap_agent_id,
        )
    } else {
        Vec::new()
    };
    let callable: Arc<dyn CallableInventoryReader> = match (
        deps.mcp.clone(),
        has_cap(declared_caps, "mcp") || has_cap(declared_caps, "tools"),
    ) {
        (Some(mcp), true) => Arc::new(crate::mcp_wiring::LiveCallableInventory::for_agent(
            wasm_entries,
            mcp,
            cap_agent_id,
            &[cap_agent_id.to_string(), msg_agent_id.to_string()],
        )),
        _ if deps.tool_registry.is_some() && has_cap(declared_caps, "tools") => {
            Arc::new(cap_tools::CallableInventory::new(wasm_entries, vec![]))
        }
        _ => Arc::new(crate::context_wiring::EmptyCallableInventory),
    };

    let identity_root = workspace.join(".agent");
    let child_memory_root = child_memory
        .is_some()
        .then(|| workspace.join(".agent").join("memory"));
    let child_tasks_root = child_memory
        .is_some()
        .then(|| cap_memory::turn_log::tasks_root(workspace));
    let child_skills_root = has_cap(declared_caps, "skills").then(|| workspace.join(".agent"));
    // Embedding follows THIS child's chat provider (its own `llm:` policy),
    // resolved per call — not the root's posture at daemon start.
    let embedding = AgentEmbedding::over_gateway(deps.gateway.clone(), cap_agent_id);

    let live_grants = deps.grant_store.as_ref().map(|store| {
        let store = Arc::clone(store);
        let ws = workspace.to_path_buf();
        Arc::new(move |id: &str| {
            crate::context_wiring::format_active_grants(&store, id, Some(ws.as_path()))
        }) as crate::context_wiring::LiveGrantsSource
    });
    let child_yaml = crate::agent_config::read_agent_yaml(workspace);
    let runtime_info = advance_context_engine::RuntimeInfoView {
        runtime_version: deps.runtime_version.clone(),
        agent_kind: agent_tree
            .agent_kind(cap_agent_id)
            .map(|k| {
                match k {
                    advance_shared_types::agent_tree::AgentKind::Root => "root",
                    advance_shared_types::agent_tree::AgentKind::Child => "child",
                    advance_shared_types::agent_tree::AgentKind::Sub => "sub",
                }
                .to_string()
            })
            .or_else(|| Some("child".to_string())),
        parent_agent: agent_tree.parent_of(cap_agent_id),
        // The root the fs tools resolve paths against, shown as `.`: they take paths
        // relative to it and refuse absolute ones, so the prompt shows no host path.
        workspace: Some(".".to_string()),
        capabilities: declared_caps.to_vec(),
        mode: Some("child-serve".to_string()),
        llm_provider: deps.llm_provider.clone(),
        llm_model: (!deps.assembler_model.is_empty()).then(|| deps.assembler_model.clone()),
        memory_enabled: child_memory.is_some(),
        skills_enabled: child_skills_root.is_some(),
        // Re-read per assembly by the builder's live runtime-info reader.
        embedding_enabled: (embedding.live_model)().is_some(),
        mcp_enabled: has_cap(declared_caps, "mcp"),
        capability_preset: crate::agent_config::yaml_capability_preset(child_yaml.as_deref()),
        active_grants: live_grants
            .as_ref()
            .map(|f| f(cap_agent_id))
            .unwrap_or_default(),
        execution_mode: Some("normal".to_string()),
        auto_safety_limits: crate::context_wiring::format_run_safety_limits(&deps.run_budget),
        message_targets: Vec::new(),
        timezone: Some(
            crate::timezone::resolve_home_timezone(deps.home_root.as_deref().or(Some(workspace)))
                .name()
                .to_string(),
        ),
        secret_placeholders: deps
            .secret_dependencies
            .get(cap_agent_id)
            .cloned()
            .unwrap_or_default(),
        contractors_status: deps
            .callable_dispatcher
            .as_ref()
            .and_then(|d| d.contractors_status_for(cap_agent_id)),
    };

    let sqlite_index = child_index.or_else(|| deps.memory_index.clone());
    let host_fn_inventory = match deps.callable_dispatcher.as_ref() {
        Some(disp) => Arc::new(CatalogHostFnInventory::with_lookup(
            Arc::clone(&deps.callable_registry),
            disp.caps_lookup(),
            cap_agent_id.to_string(),
        )),
        None => Arc::new(CatalogHostFnInventory::new(
            Arc::clone(&deps.callable_registry),
            declared_caps.to_vec(),
        )),
    };
    let live_capabilities = deps.callable_dispatcher.as_ref().map(|disp| {
        let lookup = disp.caps_lookup();
        Arc::new(move |id: &str| lookup.capabilities(id))
            as crate::context_wiring::LiveCapabilitiesSource
    });
    let contractors_status = deps.callable_dispatcher.as_ref().map(|disp| {
        let disp = Arc::clone(disp);
        Arc::new(move |id: &str| disp.contractors_status_for(id))
            as crate::context_wiring::LiveContractorsStatusSource
    });
    let home_tz_source = Arc::new(crate::timezone::HomeTimezoneResolver::new(
        deps.home_root
            .clone()
            .or_else(|| Some(workspace.to_path_buf())),
    ))
    .into_source();
    let live_timezone: crate::context_wiring::LiveTimezoneSource = {
        let home_tz = Arc::clone(&home_tz_source);
        Arc::new(move || Some(home_tz().name().to_string()))
    };
    let turn_time: Arc<dyn advance_context_engine::TurnTimeContextReader> = Arc::new(
        crate::timezone::ProductionTurnTimeReader::new(home_tz_source, deps.reply_registry.clone()),
    );
    let inner = crate::context_wiring::build_context_assembler_for_agent_production(
        crate::context_wiring::ProductionAssemblerParts {
            event_bus: deps.event_bus.clone(),
            callable_inventory: callable,
            host_fn_inventory,
            agent_tree,
            memory: child_memory,
            write_agent_id: cap_agent_id,
            query_aliases: &[cap_agent_id.to_string(), msg_agent_id.to_string()],
            memory_root: child_memory_root.as_deref(),
            tasks_root: child_tasks_root.as_deref(),
            workspace_root: Some(workspace),
            skills_agent_root: child_skills_root.as_deref(),
            decomposition,
            pack_skills: deps
                .pack_runtime
                .clone()
                .filter(|_| has_cap(declared_caps, "tools"))
                .map(|runtime| {
                    Arc::new(PackSkillSummaryReader::new(runtime))
                        as Arc<dyn advance_context_engine::ports::SkillSummaryReader>
                }),
            identity_agent_root: Some(&identity_root),
            embedding: Some(embedding),
            sqlite_index,
            runtime_info: Some(runtime_info),
            report_sink: Some(deps.context_store.clone()),
            light_llm: Some(Arc::new(GatewayLightLlm::new(&deps.gateway, cap_agent_id))),
            native_tools: Some(Arc::new(crate::context_wiring::GatewayNativeTools::new(
                deps.gateway.clone(),
            ))),
            chat_model: Some(crate::context_wiring::gateway_chat_model_source(
                deps.gateway.clone(),
                cap_agent_id,
            )),
            context_loading: Some(deps.context_loading.clone()),
            live_capabilities,
            contractors_status,
            live_timezone: Some(live_timezone),
            live_grants,
            turn_time: Some(turn_time),
        },
    );

    if let Some(guard) = &deps.repetition_guard {
        guard.register_agent_assembler(cap_agent_id, &inner);
        guard.register_agent_assembler(msg_agent_id, &inner);
    }
    if !deps.assembler_model.is_empty() {
        driver = driver.with_model(deps.assembler_model.clone());
    }
    let publishing: Arc<dyn ContextAssembler> = Arc::new(
        PublishingContextAssembler::new(inner, deps.gateway.clone(), cap_agent_id.to_string())
            .with_repetition_guard(deps.repetition_guard.clone()),
    );
    driver.with_context_assembler(publishing)
}

/// Open the durable cap-memory SQLite index if `memory_root` is present.
/// Fail-soft: a missing / unreadable file is logged and returns `None`.
pub fn open_shared_memory_index(
    memory_root: Option<&Path>,
    log: &LogHandle,
) -> Option<Arc<dyn cap_memory::SqliteIndex + Send + Sync>> {
    let root = memory_root?;
    match cap_memory::RusqliteSqliteIndex::open(root.join("index.sqlite")) {
        Ok(idx) => Some(Arc::new(idx)),
        Err(e) => {
            log.err(
                log_keys::MEMORY_INDEX_FALLBACK,
                format!(
                    "advance start: durable memory index open failed ({e}); using the in-memory index"
                ),
            );
            None
        }
    }
}

/// Resolve the default chat model / provider id the assemblers stamp on reports.
pub fn resolve_assembler_model(
    providers: &[advance_runtime::config::LlmProviderConfig],
) -> (String, Option<String>) {
    match resolve_provider_and_model(providers, None) {
        Ok(r) => (r.model, Some(r.id)),
        Err(_) => (String::new(), None),
    }
}

/// `ToolRegistry::list` is async; child spawn is sync. Drive it on an owned
/// current-thread runtime on a side thread — never `Handle::block_on`
/// (workspace clippy bans it; it panics on a worker).
fn list_tools_blocking(reg: &Arc<dyn ToolRegistry>) -> Vec<cap_tools::ToolInfo> {
    let reg = Arc::clone(reg);
    std::thread::Builder::new()
        .name("child-tools-list".into())
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()
                .map(|rt| rt.block_on(cap_tools::ToolRegistry::list(reg.as_ref())))
                .unwrap_or_default()
        })
        .ok()
        .and_then(|join| join.join().ok())
        .unwrap_or_default()
}
