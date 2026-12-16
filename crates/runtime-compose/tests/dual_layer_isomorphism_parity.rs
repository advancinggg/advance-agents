//! CONTRACT-261 Dual-Layer Isomorphism parity witnesses (`Environment::Native` vs
//! `Environment::Wasm`).
//!
//! Runs the exact same scripted multi-tool Agent turns through BOTH:
//! - `NativeMessageHandler` (`crates/agent-behavior-native` + direct-JSON `HostCapabilities`), and
//! - `WasmMessageHandler` (`guest-rust-callables` Component + WIT `agent-llm` / `agent-callables`),
//! over the real `LlmGateway`, `CallableDispatcher`, `cap-fs` virtual territory, and
//! `CONTRACT-216` protected-turn execution boundary (`TurnExecutionBoundaryImpl`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use advance_messaging::{
    AgentIdBridge, MailboxStore, ProtectedTurnExecutionBoundary as _, TurnExecutionBoundaryImpl,
    TurnMailboxDelivery,
};
use advance_reply_tracker::{canonical_turn_identity_facades, compose_turn_attribution_facades};
use advance_runtime::callable_registry::InMemoryCallableRegistry;
use advance_runtime::capability_injector::CapabilityInjector;
use advance_runtime::circuit_breaker::DefaultCircuitBreakerBus;
use advance_runtime::config::{RuntimeConfig, RuntimeConfigProvider, WasmConfig};
use advance_runtime::host_registry::{HostRegistry, InMemoryHostRegistry};
use advance_runtime::ComponentRuntime;
use advance_runtime_compose::agent_loop::{
    NativeMessageHandler, StoreMailboxReader, WasmMessageHandler,
};
use advance_runtime_compose::callables::{
    read_page_tokens, register_agent_callables, register_fs_callables, CallableDispatcher,
    FsReadPaging, StaticCaps,
};
use advance_scheduler::agent_loop::AgentLoopDriverImpl;
use advance_scheduler::hook::{
    BootstrapError, HookError, MessageHandler, ProtectedTurnExecutionBoundary, RunBootstrap,
    TurnEnd, TurnObserver, TurnOutcome,
};
use advance_scheduler::types::{ComponentConfig, ComponentId, WasmInstance};
use advance_scheduler::TurnControlRegistry;
use advance_shared_types::agent_tree::{
    AgentId, AgentKind, AgentNode, AgentStatus, AgentTreeReader, AgentTreeSnapshot,
    AgentTreeSnapshotData,
};
use advance_shared_types::capability::{
    BudgetDecision, CapParams, CapRequest, CapabilityId, GrantDecision,
};
use advance_shared_types::context::{
    AssemblyContext, AssemblyError, AssemblyResult, ContextAssembler, LlmMessage, TierTokenCounts,
};
use advance_shared_types::event::Event;
use advance_shared_types::execution::Environment;
use advance_shared_types::mailbox::{
    ActionResult, AgentAction, AgentActionDispatcher, DequeuedTurnGuard, DispatchError,
    MailboxReader, MailboxTurnIdentity, Message, MessageKind,
};
use advance_shared_types::memory::{PostProcessorError, PostProcessorHook};
use advance_shared_types::outbound::DeliveryReport;
use advance_shared_types::progress_lifecycle_recovery::{
    ProgressLifecycleRecoveryJournal, RecoveryJournalConfig,
};
use advance_shared_types::repetition::{OutputHash, RepetitionDecision, ToolCallSignature};
use advance_shared_types::security_validator::{
    HttpRequest, HttpResponse, LeakDetector, RedirectCheck, SsrfGuard,
};
use advance_shared_types::traits::{EventBusEmit, GrantCheck, RepetitionGuardCheck, RunBudget};
use advance_shared_types::turn_attribution::{
    CostAttributionLookup, QueuedTurnSpec, TurnAttributionAuthorityFactory,
    TurnAttributionAuthorityParts, TurnCompletionOwner, TurnCostAttributionReadPort,
    TurnStartOutcome,
};
use advance_shared_types::turn_cancel::TurnCancelPort;
use advance_shared_types::SessionId;
use cap_fs::{
    register_agent_fs, DefaultAtomicWriter, DefaultVirtualPathResolver, MetaSchemaLoader,
    StubFileHistoryProvider,
};
use cap_http::rate_limit::{AlwaysAllow, RateLimiter};
use cap_http::{
    DefaultHttpSecurityChain, DefaultLeakDetector, DefaultSsrfGuard, ExecutorError, HttpExecutor,
    MockResolver,
};
use cap_llm::{register_agent_llm_with_turn_cost, CallableCatalogPort, LlmGateway};
use cap_secrets::{InMemorySecretStorage, SecretStorage, SecretStore};
use serde_json::{json, Value};
use tempfile::TempDir;
use zeroize::Zeroizing;

const CALLABLES_CORE: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-callables.core.wasm");

const COLON_AGENT: &str = "agent:iso-root";
const BARE_AGENT: &str = "iso-root";
const PEER_HOST: &str = "iso-llm.example.test";
const PEER_ENDPOINT: &str = "https://iso-llm.example.test";
const CHAT_URL: &str = "https://iso-llm.example.test/v1/chat/completions";
const API_KEY_SECRET: &str = "iso-api-key";
const IDENTITY_PREFIX: &str = "ISO-SYSTEM-IDENTITY-V1";

#[derive(Clone, Copy, Debug)]
enum GrantPolicy {
    AllowAll,
    DenyFs,
    DenyLlm,
}

struct ConfigurableGrant(GrantPolicy);

impl GrantCheck for ConfigurableGrant {
    fn check(
        &self,
        _agent_id: &str,
        capability: &str,
        _function: &str,
        _params: &CapParams,
    ) -> GrantDecision {
        match (self.0, capability) {
            (GrantPolicy::AllowAll, _) => GrantDecision::Allow,
            (GrantPolicy::DenyFs, "fs") => GrantDecision::Deny("policy-deny-fs".into()),
            (GrantPolicy::DenyLlm, "llm") => GrantDecision::Deny("policy-deny-llm".into()),
            _ => GrantDecision::Allow,
        }
    }
}

struct AllowAllBudget;
impl RunBudget for AllowAllBudget {
    fn check(&self, _: &str, _: u64, _: f64) -> BudgetDecision {
        BudgetDecision::Allow
    }
    fn commit(&self, _: &str, _: u64, _: f64) {}
}

struct PassRepetition;
impl RepetitionGuardCheck for PassRepetition {
    fn record_tool_call(&self, _: &str, _: ToolCallSignature) -> RepetitionDecision {
        RepetitionDecision::Pass
    }
    fn record_output(&self, _: &str, _: OutputHash) -> RepetitionDecision {
        RepetitionDecision::Pass
    }
}

struct CaptureBus {
    events: Mutex<Vec<Event>>,
}

impl CaptureBus {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
        })
    }

    fn callable_invocations(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.event_type == "callable.invoked")
            .filter_map(|e| {
                e.payload
                    .get("callable")
                    .or_else(|| e.payload.get("name"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect()
    }
}

impl EventBusEmit for CaptureBus {
    fn emit(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
}

struct StaticConfigProvider(Arc<RwLock<Arc<RuntimeConfig>>>);

impl RuntimeConfigProvider for StaticConfigProvider {
    fn current(&self) -> Arc<RuntimeConfig> {
        self.0.read().unwrap().clone()
    }
    fn subscribe(&self) -> tokio::sync::mpsc::Receiver<Arc<RuntimeConfig>> {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        rx
    }
    fn last_error(&self) -> Option<String> {
        None
    }
}

struct OneAgentTree {
    nodes: Vec<AgentNode>,
}

impl OneAgentTree {
    fn new(workspace: PathBuf) -> Self {
        Self {
            nodes: vec![AgentNode {
                id: AgentId(BARE_AGENT.to_string()),
                kind: AgentKind::Root,
                parent: None,
                workspace_path: workspace,
                capabilities: Vec::new(),
                template_ref: None,
                status: AgentStatus::Active,
            }],
        }
    }
}

impl AgentTreeReader for OneAgentTree {
    fn parent_of(&self, _: &str) -> Option<String> {
        None
    }
    fn children_of(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn siblings_of(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn agent_exists(&self, id: &str) -> bool {
        self.nodes.iter().any(|n| n.id.0 == id)
    }
    fn agent_kind(&self, id: &str) -> Option<AgentKind> {
        self.nodes
            .iter()
            .find(|n| n.id.0 == id)
            .map(|n| n.kind.clone())
    }
    fn capabilities(&self, _: &str) -> Vec<advance_shared_types::agent_tree::Capability> {
        Vec::new()
    }
}

impl AgentTreeSnapshot for OneAgentTree {
    fn snapshot(&self) -> AgentTreeSnapshotData {
        AgentTreeSnapshotData {
            handles: Default::default(),
            nodes: self.nodes.clone(),
            parent_of: HashMap::new(),
            children_of: HashMap::new(),
            peer_slug_map: HashMap::new(),
            revision: 0,
        }
    }
}

#[derive(Clone)]
struct Hold {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

/// Deterministic scripted OpenAI chat-completions peer:
/// - Round 1 (no tool messages yet): emits `write` (`plan.md`)
/// - Round 2 (1 tool message): if `write` succeeded, emits `read` (`plan.md`); if `write`
///   returned an error (`is_error` / `"error"`), answers `"write-denied-recovered"`
/// - Round 3+ (2+ tool messages): answers `"plan-verified:<turn-count>"`
struct MultiToolPeer {
    bodies: Mutex<Vec<Value>>,
    hold: Mutex<Option<Hold>>,
}

impl MultiToolPeer {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            bodies: Mutex::new(Vec::new()),
            hold: Mutex::new(None),
        })
    }

    fn hold_next(&self) -> Hold {
        let h = Hold {
            entered: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
        };
        *self.hold.lock().unwrap() = Some(h.clone());
        h
    }

    fn bodies(&self) -> Vec<Value> {
        self.bodies.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl HttpExecutor for MultiToolPeer {
    async fn execute(
        &self,
        req: &HttpRequest,
        _redirect_check: Arc<dyn RedirectCheck>,
    ) -> Result<HttpResponse, ExecutorError> {
        if req.url != CHAT_URL {
            return Ok(json_http(
                404,
                json!({ "error": { "message": "not found" } }),
            ));
        }
        let body: Value = serde_json::from_slice(&req.body).expect("valid chat json");
        self.bodies.lock().unwrap().push(body.clone());
        let maybe_hold = self.hold.lock().unwrap().take();
        if let Some(hold) = maybe_hold {
            hold.entered.notify_one();
            hold.release.notified().await;
        }

        let msgs = body
            .get("messages")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let tool_msgs: Vec<&Value> = msgs
            .iter()
            .filter(|m| m.get("role").and_then(Value::as_str) == Some("tool"))
            .collect();

        let response = match tool_msgs.len() {
            0 => json!({
                "id": "chatcmpl-r1",
                "object": "chat.completion",
                "model": "iso-model",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": null,
                        "tool_calls": [{
                            "id": "call_write_1",
                            "type": "function",
                            "function": {
                                "name": "write",
                                "arguments": json!({
                                    "path": "plan.md",
                                    "content": "# Isomorphic Plan\nAll layers aligned.\n"
                                }).to_string()
                            }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }],
                "usage": { "prompt_tokens": 12, "completion_tokens": 8 }
            }),
            1 => {
                let first_tool_content = tool_msgs[0]
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if first_tool_content.contains("grant")
                    || first_tool_content.contains("denied")
                    || first_tool_content.contains("error")
                {
                    json!({
                        "id": "chatcmpl-r2-denied",
                        "object": "chat.completion",
                        "model": "iso-model",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "write-denied-recovered"
                            },
                            "finish_reason": "stop"
                        }],
                        "usage": { "prompt_tokens": 16, "completion_tokens": 5 }
                    })
                } else {
                    json!({
                        "id": "chatcmpl-r2",
                        "object": "chat.completion",
                        "model": "iso-model",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_read_2",
                                    "type": "function",
                                    "function": {
                                        "name": "read",
                                        "arguments": json!({ "path": "plan.md" }).to_string()
                                    }
                                }]
                            },
                            "finish_reason": "tool_calls"
                        }],
                        "usage": { "prompt_tokens": 18, "completion_tokens": 7 }
                    })
                }
            }
            _ => json!({
                "id": "chatcmpl-r3",
                "object": "chat.completion",
                "model": "iso-model",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "isomorphic-plan-verified"
                    },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 24, "completion_tokens": 6 }
            }),
        };
        Ok(json_http(200, response))
    }
}

fn json_http(status: u16, value: Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: serde_json::to_vec(&value).expect("serialize response"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DrainRecord {
    turn_id: String,
    incarnation: [u8; 16],
    epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DestroyRecord {
    turn_id: String,
    incarnation: [u8; 16],
}

struct RecordingBoundary {
    inner: TurnExecutionBoundaryImpl,
    drained: Mutex<Vec<DrainRecord>>,
    destroyed: Mutex<Vec<DestroyRecord>>,
}

impl RecordingBoundary {
    fn drained(&self) -> Vec<DrainRecord> {
        self.drained.lock().unwrap().clone()
    }

    fn destroyed(&self) -> Vec<DestroyRecord> {
        self.destroyed.lock().unwrap().clone()
    }
}

impl ProtectedTurnExecutionBoundary for RecordingBoundary {
    fn begin(
        &self,
        identity: &MailboxTurnIdentity,
        guard: DequeuedTurnGuard,
    ) -> Result<TurnStartOutcome, HookError> {
        self.inner
            .begin(identity, guard)
            .map_err(|_| HookError::Failure("protected-turn-start-failed".into()))
    }

    fn finish_drained(
        &self,
        identity: &MailboxTurnIdentity,
        store_incarnation: [u8; 16],
        store_epoch: u64,
    ) -> Result<(), HookError> {
        self.inner
            .finish_drained(identity, store_incarnation, store_epoch)
            .map_err(|_| HookError::Failure("protected-turn-finish-failed".into()))?;
        self.drained.lock().unwrap().push(DrainRecord {
            turn_id: identity.turn_id.clone(),
            incarnation: store_incarnation,
            epoch: store_epoch,
        });
        Ok(())
    }

    fn finish_store_destroyed(
        &self,
        identity: &MailboxTurnIdentity,
        store_incarnation: [u8; 16],
    ) -> Result<(), HookError> {
        self.inner
            .finish_store_destroyed(identity, store_incarnation)
            .map_err(|_| HookError::Failure("protected-turn-destroy-failed".into()))?;
        self.destroyed.lock().unwrap().push(DestroyRecord {
            turn_id: identity.turn_id.clone(),
            incarnation: store_incarnation,
        });
        Ok(())
    }
}

struct RecordingDispatcher {
    replies: Mutex<Vec<Vec<u8>>>,
}

impl RecordingDispatcher {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            replies: Mutex::new(Vec::new()),
        })
    }

    fn replies(&self) -> Vec<String> {
        self.replies
            .lock()
            .unwrap()
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect()
    }
}

#[async_trait::async_trait]
impl AgentActionDispatcher for RecordingDispatcher {
    async fn dispatch(
        &self,
        _: &str,
        _: &Message,
        actions: &[AgentAction],
    ) -> Result<DeliveryReport, DispatchError> {
        for action in actions {
            self.replies.lock().unwrap().push(action.payload.clone());
        }
        Ok(DeliveryReport::empty())
    }
}

struct NoopPostProcessor;
#[async_trait::async_trait]
impl PostProcessorHook for NoopPostProcessor {
    async fn run(&self, _: &str, _: &Message, _: &ActionResult) -> Result<(), PostProcessorError> {
        Ok(())
    }
}

struct NoopRunBootstrap;
#[async_trait::async_trait]
impl RunBootstrap for NoopRunBootstrap {
    async fn ensure_run(&self, agent: &str) -> Result<String, BootstrapError> {
        Ok(format!("run-{agent}"))
    }
}

struct FixedAssembler;
#[async_trait::async_trait]
impl ContextAssembler for FixedAssembler {
    async fn assemble(&self, _: AssemblyContext) -> Result<AssemblyResult, AssemblyError> {
        Ok(AssemblyResult {
            messages: Vec::new(),
            routing_method: "iso".into(),
            routing_confidence: 1.0,
            is_new_task: true,
            tier_token_counts: TierTokenCounts {
                tier1a: 0,
                tier1b: 0,
                tier2: 0,
                tier3: 0,
            },
            task_id: None,
        })
    }
    fn inject_tier3_warning(&self, _: &str, _: &str) {}
}

struct SignalObserver {
    outcomes: Mutex<Vec<(String, TurnOutcome)>>,
    notify: tokio::sync::Notify,
}

impl SignalObserver {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            outcomes: Mutex::new(Vec::new()),
            notify: tokio::sync::Notify::new(),
        })
    }

    async fn wait_for_count(&self, count: usize) -> Vec<(String, TurnOutcome)> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let notified = self.notify.notified();
            {
                let guard = self.outcomes.lock().unwrap();
                if guard.len() >= count {
                    return guard.clone();
                }
            }
            tokio::time::timeout_at(deadline, notified)
                .await
                .expect("timed out waiting for turn completion");
        }
    }
}

impl TurnObserver for SignalObserver {
    fn on_turn_end(&self, _agent_id: &str, end: &TurnEnd) {
        self.outcomes
            .lock()
            .unwrap()
            .push((end.message_id.clone(), end.outcome));
    }

    fn on_turn_complete(&self, _agent_id: &str) {
        self.notify.notify_waiters();
    }
}

struct LayerRig {
    _tmp: TempDir,
    agent_workspace: PathBuf,
    peer: Arc<MultiToolPeer>,
    bus: Arc<CaptureBus>,
    store: Arc<MailboxStore>,
    cost: Arc<dyn TurnCostAttributionReadPort>,
    boundary: Arc<RecordingBoundary>,
    dispatcher: Arc<RecordingDispatcher>,
    observer: Arc<SignalObserver>,
    turn_control: Arc<TurnControlRegistry>,
    handler: Arc<dyn MessageHandler>,
}

impl LayerRig {
    fn build(env: Environment, grant_policy: GrantPolicy) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let workspace_root = tmp.path().join("ws");
        let agent_workspace = workspace_root.join(BARE_AGENT);
        std::fs::create_dir_all(&agent_workspace).expect("create agent workspace");

        // C216 protected turn authority + mailbox + recording execution boundary.
        let config = RecoveryJournalConfig::new_at_composition(
            tmp.path().join("journal"),
            tmp.path().join("anchor/root.anchor"),
            NonZeroU32::MIN,
            Zeroizing::new([0x61; 32]),
        )
        .expect("recovery config");
        let journal = ProgressLifecycleRecoveryJournal::open_at_composition(config)
            .expect("open recovery journal");
        let (turn_recovery, _progress_recovery) = journal.split_at_composition();
        let TurnAttributionAuthorityParts {
            activation_staging: _,
            registry_issuer,
            mailbox_admission_issuer,
            mailbox_removal_issuer,
            mailbox_dequeue_issuer,
            mailbox_publish_verifier,
            store_quiescence_issuer,
            source_quiescence_recovery_issuer: _,
            source_quiescence_verifier: _,
            verifier,
        } = TurnAttributionAuthorityFactory::new_at_composition(
            &mut rand::rngs::OsRng,
            turn_recovery,
        )
        .expect("C216 authority");
        let (dispatch, execution, reply, mailbox, raw_cost) =
            compose_turn_attribution_facades(64, registry_issuer, verifier)
                .expect("C216 provider")
                .move_to_composition();
        let bridge = Arc::new(AgentIdBridge::from_pairs([(COLON_AGENT, BARE_AGENT)]));
        let (_reply_routing, cost) = canonical_turn_identity_facades(reply, raw_cost, bridge);
        let store = Arc::new(MailboxStore::new_with_turn_attribution(
            NonZeroUsize::new(16).unwrap(),
            mailbox_admission_issuer,
            mailbox_removal_issuer,
            mailbox_dequeue_issuer,
            mailbox_publish_verifier,
            dispatch,
            mailbox,
            Arc::clone(&execution),
        ));
        let boundary = Arc::new(RecordingBoundary {
            inner: TurnExecutionBoundaryImpl::new(store_quiescence_issuer, execution),
            drained: Mutex::new(Vec::new()),
            destroyed: Mutex::new(Vec::new()),
        });

        // Shared LLM gateway + callable dispatcher + cap-fs over identical grant policy.
        let bus = CaptureBus::new();
        let bus_dyn: Arc<dyn EventBusEmit> = bus.clone();
        let peer = MultiToolPeer::new();
        let storage: Arc<dyn SecretStorage> = Arc::new(InMemorySecretStorage::new());
        let secrets = Arc::new(SecretStore::new(Zeroizing::new([0x42; 32]), storage));
        secrets
            .store(API_KEY_SECRET, "iso-secret-token")
            .expect("store secret");
        let leak: Arc<dyn LeakDetector> = Arc::new(DefaultLeakDetector::new());
        let rl: Arc<dyn RateLimiter> = Arc::new(AlwaysAllow);
        let resolver = MockResolver::new().with(
            PEER_HOST,
            vec!["8.8.8.8".parse::<IpAddr>().expect("public ip")],
        );
        let ssrf: Arc<dyn SsrfGuard> =
            Arc::new(DefaultSsrfGuard::with_resolver(Box::new(resolver)));
        let chain = Arc::new(DefaultHttpSecurityChain::new(
            secrets,
            leak,
            ssrf,
            rl,
            peer.clone() as Arc<dyn HttpExecutor>,
        ));
        let runtime_cfg: RuntimeConfig = serde_yml::from_str(&format!(
            r#"
wasm:
  max_memory_pages: 256
  epoch_interruption_ms: 100
  fuel_enabled: true
llm-providers:
  - id: iso
    endpoint: {PEER_ENDPOINT}
    api-key-secret: {API_KEY_SECRET}
    model-aliases:
      default: iso-model
    cost-per-mtoken-in: 1.0
    cost-per-mtoken-out: 2.0
    rate-limit:
      requests-per-minute: 1000
      tokens-per-minute: 400000
cron:
  max_jitter_ratio: 0.1
git:
  gc_interval_hours: 24
  max_tracked_file_mb: 10
secrets:
  master-key-source: keychain
  env-var-name: SECRETS_MASTER_KEY
post-processor:
  llm-model: sonnet-light
  llm-failure-cooldown-seconds: 600
"#
        ))
        .expect("parse runtime config");
        let cfg_provider: Arc<dyn RuntimeConfigProvider> = Arc::new(StaticConfigProvider(
            Arc::new(RwLock::new(Arc::new(runtime_cfg))),
        ));
        let gateway = Arc::new(LlmGateway::new(
            cfg_provider,
            chain,
            Arc::new(AllowAllBudget),
            bus_dyn.clone(),
            Arc::new(PassRepetition),
            BARE_AGENT.to_string(),
        ));
        gateway.publish_assembled(
            BARE_AGENT,
            Arc::from(vec![LlmMessage {
                role: "system".into(),
                content: IDENTITY_PREFIX.into(),
            }]),
        );

        let tree = Arc::new(OneAgentTree::new(agent_workspace.clone()));
        let fs_resolver = Arc::new(DefaultVirtualPathResolver::new(
            workspace_root,
            tree as Arc<dyn AgentTreeSnapshot>,
        ));
        let schema = Arc::new(MetaSchemaLoader::new_with_default(PathBuf::new()));
        let host_reg: Arc<dyn HostRegistry> = Arc::new(InMemoryHostRegistry::new());
        let callable_reg = Arc::new(InMemoryCallableRegistry::new());
        let _reaper =
            register_agent_llm_with_turn_cost(&*host_reg, gateway.clone(), Some(Arc::clone(&cost)));
        let read_paging = FsReadPaging {
            resolver: fs_resolver.clone(),
            emitter: bus_dyn.clone(),
            page_tokens: Arc::new(|_: &str| read_page_tokens(None)),
        };
        let direct_fs = register_agent_fs(
            &*host_reg,
            fs_resolver,
            bus_dyn.clone(),
            schema,
            Arc::new(StubFileHistoryProvider),
            Arc::new(DefaultAtomicWriter),
            None,
            None,
            None,
            None,
            None,
        );
        register_fs_callables(&*callable_reg, &direct_fs, read_paging);

        let grant: Arc<dyn GrantCheck> = Arc::new(ConfigurableGrant(grant_policy));
        let breaker = Arc::new(DefaultCircuitBreakerBus::new());
        let callable_dispatcher = Arc::new(CallableDispatcher::new(
            callable_reg,
            Arc::new(StaticCaps(vec!["llm".into(), "fs".into()])),
            Arc::clone(&grant),
            breaker.clone(),
            Arc::new(PassRepetition),
            bus_dyn.clone(),
        ));
        register_agent_callables(&*host_reg, Arc::clone(&callable_dispatcher));
        gateway
            .set_callable_catalog(Arc::clone(&callable_dispatcher) as Arc<dyn CallableCatalogPort>);
        callable_dispatcher.bind_gateway(gateway.clone());

        let turn_control = Arc::new(TurnControlRegistry::new());
        turn_control.register_aliases(&[BARE_AGENT, COLON_AGENT]);
        let caps = vec![
            CapRequest {
                capability: CapabilityId::from("llm"),
            },
            CapRequest {
                capability: CapabilityId::from("fs"),
            },
        ];

        let handler: Arc<dyn MessageHandler> = match env {
            Environment::Native => Arc::new(
                NativeMessageHandler::new(
                    Arc::clone(&grant),
                    breaker,
                    caps,
                    BARE_AGENT.to_string(),
                    "trace-iso".to_string(),
                )
                .with_llm_gateway(gateway)
                .with_turn_cost(Arc::clone(&cost))
                .with_callable_dispatcher(callable_dispatcher)
                .with_turn_cancel_port(Arc::clone(&turn_control) as Arc<dyn TurnCancelPort>),
            ),
            Environment::Wasm => {
                let injector = Arc::new(CapabilityInjector::new(
                    host_reg,
                    Arc::clone(&grant),
                    breaker,
                ));
                let runtime = Arc::new(
                    ComponentRuntime::new(&WasmConfig {
                        max_memory_pages: 256,
                        epoch_interruption_ms: 100,
                        fuel_enabled: true,
                    })
                    .expect("wasm runtime"),
                );
                let component = build_agent::encode_core_to_component(CALLABLES_CORE)
                    .expect("encode guest-rust-callables");
                let loaded = runtime.load_component(&component).expect("load component");
                Arc::new(
                    WasmMessageHandler::new(
                        runtime,
                        loaded,
                        injector,
                        caps,
                        BARE_AGENT.to_string(),
                        "trace-iso".to_string(),
                    )
                    .with_llm_gateway(gateway)
                    .with_turn_cancel_port(Arc::clone(&turn_control) as Arc<dyn TurnCancelPort>),
                )
            }
            Environment::OsSandbox => unreachable!("not a dialogue engine layer"),
        };

        Self {
            _tmp: tmp,
            agent_workspace,
            peer,
            bus,
            store,
            cost,
            boundary,
            dispatcher: RecordingDispatcher::new(),
            observer: SignalObserver::new(),
            turn_control,
            handler,
        }
    }

    fn spawn_serve_loop(&self) -> tokio::task::JoinHandle<()> {
        let reader: Arc<dyn MailboxReader> =
            Arc::new(StoreMailboxReader::new(Arc::clone(&self.store)));
        let driver = AgentLoopDriverImpl::new(
            reader,
            Arc::new(FixedAssembler),
            Arc::new(NoopPostProcessor),
            Arc::clone(&self.dispatcher) as Arc<dyn AgentActionDispatcher>,
            Arc::new(NoopRunBootstrap),
            Arc::clone(&self.handler),
        )
        .with_protected_turn_boundary(
            Arc::clone(&self.boundary) as Arc<dyn ProtectedTurnExecutionBoundary>
        )
        .with_turn_observer(Arc::clone(&self.observer) as Arc<dyn TurnObserver>)
        .with_turn_control(Arc::clone(&self.turn_control));

        let cfg = ComponentConfig {
            id: BARE_AGENT.to_string(),
            config_data: None,
            trigger_context: None,
        };
        let inst = WasmInstance::new(ComponentId::new("iso-inst".into()).unwrap());
        tokio::spawn(async move {
            driver.serve(COLON_AGENT, cfg, inst).await;
        })
    }

    fn publish_turn(&self, turn_id: &str, prompt: &str) {
        let message = Message {
            id: turn_id.into(),
            kind: MessageKind::User,
            from: "user:operator".into(),
            to: COLON_AGENT.into(),
            payload: prompt.as_bytes().to_vec(),
            context: None,
            timestamp: SystemTime::now(),
            origin: None,
        };
        self.store
            .publish_execution_turn(TurnMailboxDelivery {
                target: COLON_AGENT.into(),
                message,
                spec: QueuedTurnSpec {
                    turn_id: turn_id.into(),
                    expected_agent: COLON_AGENT.into(),
                    parent_agent: "user:operator".into(),
                    session_id: SessionId(format!("exec_{turn_id}")),
                    slot: 0,
                    completion_owner: TurnCompletionOwner::ExecutionBoundary,
                    original_task_id: Some(format!("task-{turn_id}")),
                    original_run_id: Some(format!("run-{turn_id}")),
                    original_reply_to: Some("user:operator".into()),
                },
            })
            .expect("publish protected turn");
    }
}

fn mask_entity_ulids(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("id: e-") {
        out.push_str(&rest[..idx + 6]);
        let after = &rest[idx + 6..];
        if after.len() >= 26
            && after.as_bytes()[..26]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            out.push_str("<ULID>");
            rest = &after[26..];
        } else {
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn mask_value_ulids(val: &mut Value) {
    match val {
        Value::String(s) => *s = mask_entity_ulids(s),
        Value::Array(arr) => {
            for item in arr {
                mask_value_ulids(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                mask_value_ulids(v);
            }
        }
        _ => {}
    }
}

/// Normalize each recorded chat-completions wire body to its `(role, content, tool_calls, tool_call_id)`
/// message transcript (masking per-run generated entity ULIDs from mandatory Markdown frontmatter)
/// so `Environment::Native` and `Environment::Wasm` wire transcripts can be compared directly.
fn normalized_transcripts(bodies: &[Value]) -> Vec<Vec<Value>> {
    bodies
        .iter()
        .map(|body| {
            let mut msgs = body
                .get("messages")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for m in &mut msgs {
                mask_value_ulids(m);
            }
            msgs
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_261_dual_layer_isomorphism_multi_tool_turn_and_c216_quiescence_parity() {
    async fn run_two_turns(
        env: Environment,
    ) -> (
        Vec<String>,
        Option<String>,
        Vec<String>,
        Vec<Vec<Value>>,
        Vec<DrainRecord>,
        Vec<DestroyRecord>,
    ) {
        let rig = LayerRig::build(env, GrantPolicy::AllowAll);
        let serve = rig.spawn_serve_loop();

        rig.publish_turn("turn-iso-1", "draft and verify plan.md");
        let outcomes_1 = rig.observer.wait_for_count(1).await;
        assert_eq!(outcomes_1[0], ("turn-iso-1".into(), TurnOutcome::Completed));
        assert_eq!(
            rig.cost.cost_attribution("turn-iso-1", COLON_AGENT),
            CostAttributionLookup::Untracked
        );

        rig.publish_turn("turn-iso-2", "repeat plan verification");
        let outcomes_2 = rig.observer.wait_for_count(2).await;
        assert_eq!(outcomes_2[1], ("turn-iso-2".into(), TurnOutcome::Completed));
        assert_eq!(
            rig.cost.cost_attribution("turn-iso-2", COLON_AGENT),
            CostAttributionLookup::Untracked
        );

        serve.abort();
        let _ = serve.await;

        let plan_on_disk = std::fs::read_to_string(rig.agent_workspace.join("plan.md"))
            .ok()
            .map(|s| mask_entity_ulids(&s));
        (
            rig.dispatcher.replies(),
            plan_on_disk,
            rig.bus.callable_invocations(),
            normalized_transcripts(&rig.peer.bodies()),
            rig.boundary.drained(),
            rig.boundary.destroyed(),
        )
    }

    let (
        native_replies,
        native_plan,
        native_invocations,
        native_transcripts,
        native_drained,
        native_destroyed,
    ) = run_two_turns(Environment::Native).await;
    let (wasm_replies, wasm_plan, wasm_invocations, wasm_transcripts, wasm_drained, wasm_destroyed) =
        run_two_turns(Environment::Wasm).await;

    // 1. Final ActionResult replies & virtual FS artifacts are byte-identical.
    assert_eq!(
        native_replies,
        vec![
            "isomorphic-plan-verified".to_string(),
            "isomorphic-plan-verified".to_string()
        ]
    );
    assert_eq!(native_replies, wasm_replies);
    assert_eq!(
        native_plan.as_deref(),
        Some(
            "---\nid: e-<ULID>\ntype: document\nname: plan\nslug: plan\ndescription: Isomorphic Plan\nlifecycle: active\n---\n# Isomorphic Plan\nAll layers aligned.\n"
        )
    );
    assert_eq!(native_plan, wasm_plan);

    // 2. Callable invocation sequence (`write` -> `read` on each turn) is identical.
    assert_eq!(native_invocations, vec!["write", "read", "write", "read"]);
    assert_eq!(native_invocations, wasm_invocations);

    // 3. Multi-round LLM wire message transcripts (system + user + assistant tool_calls + tool results)
    //    are identical across Native and Wasm.
    assert_eq!(native_transcripts.len(), 6, "3 rounds x 2 turns");
    assert_eq!(native_transcripts, wasm_transcripts);

    // 4. C216 quiescence proofs: zero destroys, two Drained proofs sharing one non-zero 16-byte
    //    incarnation with monotonic epoch 1 -> 2 on BOTH Native and Wasm.
    assert!(native_destroyed.is_empty());
    assert!(wasm_destroyed.is_empty());
    assert_eq!(native_drained.len(), 2);
    assert_eq!(wasm_drained.len(), 2);

    assert_ne!(native_drained[0].incarnation, [0u8; 16]);
    assert_eq!(
        native_drained[0].incarnation, native_drained[1].incarnation,
        "Native engine slot reuses incarnation across clean turns"
    );
    assert_eq!(native_drained[0].epoch, 1);
    assert_eq!(native_drained[1].epoch, 2);

    assert_ne!(wasm_drained[0].incarnation, [0u8; 16]);
    assert_eq!(wasm_drained[0].incarnation, wasm_drained[1].incarnation);
    assert_eq!(wasm_drained[0].epoch, 1);
    assert_eq!(wasm_drained[1].epoch, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_261_dual_layer_isomorphism_l1_grant_gating_parity() {
    // Part A: `fs` L1 grant denied during callable execution -> tool error returned to LLM,
    // zero file created on disk, identical recovery reply and wire transcript.
    for env in [Environment::Native, Environment::Wasm] {
        let rig = LayerRig::build(env, GrantPolicy::DenyFs);
        let serve = rig.spawn_serve_loop();
        rig.publish_turn("turn-deny-fs", "attempt denied write");
        let outcomes = rig.observer.wait_for_count(1).await;
        assert_eq!(
            outcomes[0],
            ("turn-deny-fs".into(), TurnOutcome::Completed),
            "{env:?} recovers cleanly from L1 tool denial"
        );
        assert_eq!(rig.dispatcher.replies(), vec!["write-denied-recovered"]);
        assert!(
            !rig.agent_workspace.join("plan.md").exists(),
            "{env:?} must not materialize plan.md when L1 fs grant is denied"
        );
        serve.abort();
        let _ = serve.await;
    }

    // Part B: `llm` L1 grant denied before model call -> both Native and Wasm fail the turn
    // before any HTTP egress reaches the peer.
    let native_llm_deny = LayerRig::build(Environment::Native, GrantPolicy::DenyLlm);
    let wasm_llm_deny = LayerRig::build(Environment::Wasm, GrantPolicy::DenyLlm);

    native_llm_deny
        .handler
        .init(ComponentConfig {
            id: BARE_AGENT.into(),
            config_data: None,
            trigger_context: None,
        })
        .await
        .expect("native init");
    wasm_llm_deny
        .handler
        .init(ComponentConfig {
            id: BARE_AGENT.into(),
            config_data: None,
            trigger_context: None,
        })
        .await
        .expect("wasm init");

    let msg = Message {
        id: "turn-deny-llm".into(),
        kind: MessageKind::User,
        from: "user:operator".into(),
        to: COLON_AGENT.into(),
        payload: b"hello".to_vec(),
        context: None,
        timestamp: SystemTime::now(),
        origin: None,
    };
    let native_err = native_llm_deny
        .handler
        .handle_message(&msg, Vec::new())
        .await
        .expect_err("native must fail when llm L1 grant is denied");
    let wasm_err = wasm_llm_deny
        .handler
        .handle_message(&msg, Vec::new())
        .await
        .expect_err("wasm must fail when llm L1 grant is denied");

    assert!(
        native_llm_deny.peer.bodies().is_empty() && wasm_llm_deny.peer.bodies().is_empty(),
        "neither engine may emit an HTTP request when L1 llm grant is denied"
    );
    assert!(
        native_err.to_string().contains("policy-deny-llm")
            && wasm_err.to_string().contains("policy-deny-llm"),
        "both engines report L1 grant denial reason: native={native_err}, wasm={wasm_err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_261_dual_layer_isomorphism_c216_cancellation_destroys_slot_and_rotates_incarnation(
) {
    for env in [Environment::Native, Environment::Wasm] {
        let rig = LayerRig::build(env, GrantPolicy::AllowAll);
        let hold = rig.peer.hold_next();
        let serve = rig.spawn_serve_loop();

        rig.publish_turn("turn-cancel-1", "long running turn");
        tokio::time::timeout(Duration::from_secs(10), hold.entered.notified())
            .await
            .expect("turn entered model call");
        let inc_before = rig
            .handler
            .trusted_store_incarnation()
            .expect("active incarnation during turn 1");

        // Preempt the active turn via TurnControlRegistry; release the HTTP hold as well so
        // any non-aborted background work cannot linger.
        assert!(
            rig.turn_control
                .cancel_active_turn(COLON_AGENT, None, "operator-stop")
                .is_some(),
            "{env:?} active turn must be registered and cancelled"
        );
        hold.release.notify_one();

        let outcomes_1 = rig.observer.wait_for_count(1).await;
        assert_eq!(outcomes_1[0].0, "turn-cancel-1");
        assert_eq!(
            rig.boundary.destroyed(),
            vec![DestroyRecord {
                turn_id: "turn-cancel-1".into(),
                incarnation: inc_before,
            }],
            "{env:?} cancelled turn must record C216 StoreDestroyed for pre-cancel incarnation"
        );
        assert!(
            rig.boundary.drained().is_empty(),
            "{env:?} cancelled turn must never record Drained"
        );

        // Next turn revives a fresh engine slot with a brand-new incarnation and epoch 1.
        rig.publish_turn("turn-after-cancel-2", "fresh turn after cancel");
        let outcomes_2 = rig.observer.wait_for_count(2).await;
        assert_eq!(
            outcomes_2[1],
            ("turn-after-cancel-2".into(), TurnOutcome::Completed)
        );
        let drained = rig.boundary.drained();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].turn_id, "turn-after-cancel-2");
        assert_ne!(
            drained[0].incarnation, inc_before,
            "{env:?} revived slot must rotate C216 incarnation"
        );
        assert_eq!(drained[0].epoch, 1);

        serve.abort();
        let _ = serve.await;
    }
}
