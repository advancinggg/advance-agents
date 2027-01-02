//! Production capability wiring for `advance start`.
//!
//! Slice AG (2026-05-11) shipped cap-grant + cap-secrets + EventBus.
//! Slice BS-1 (2026-06-01) extends [`wire_capabilities`] to register the
//! remaining capability providers and load a real master key:
//!   - **cap-fs / cap-skills / cap-memory / cap-grant agent-grant / cap-llm**
//!     host fns, each conditional on `.agent/config.yaml` declaring the
//!     capability active (the same [`yaml_declares_active_capability`] gate
//!     cap-secrets uses).
//!   - **cap-tools** host fns, registered *after* `builder.build()` because
//!     `LazyToolRegistry` needs the `ToolEngineHandle` that only exists once
//!     `ComponentRuntime` is constructed; visible to the already-built
//!     `CapabilityInjector` because `inject()` reads the shared `HostRegistry`
//!     lazily at inject time.
//!   - **Real master key**: `RuntimeConfig.secrets` → `cap_secrets::MasterKeyConfig`
//!     → [`cap_secrets::load_master_key`], replacing the Slice-AG
//!     `Zeroizing::new([0u8; 32])` placeholder. Loaded only when `secrets` or
//!     `llm` is declared (so the Slice-AG graceful-degradation contract —
//!     missing `.agent/config.yaml` → no key read — is preserved).
//!   - **cap-llm**: a real [`cap_llm::LlmGateway`] + cap-http security chain are
//!     constructed and (Slice BS-3) wired to the production
//!     [`cap_http::ReqwestHttpExecutor`]; the `NotWiredHttpExecutor` below remains
//!     only as a fail-closed fallback type. The `NotWired` budget/repetition stubs
//!     persist (unreachable on the BS-1 WIT path). agent-llm host fns are linked at
//!     L0; a full guest→generate→local-mock round-trip is waived_scope (cap-http
//!     SSRF loopback block). See MODULE-009 §3.7 (BS-3) + MODULE-012 §3.6.
//!
//! See MODULE-001 §2.7 / §3.6 for the wiring posture.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use advance_event_bus::{EventBus, EventBusConfig, EventBusError, ObservabilityReadApi};
use advance_messaging::{AgentIdBridge, DynamicRouting, MailboxStore, DEFAULT_CAPACITY};
use advance_run_manager::{RepetitionGuard, RepetitionGuardConfig, RunConfig, RunManager};
// await-leg B-2 (2026-06-22) — the production messaging-chain registration entry +
// the suspend-sink port type, consumed by the `declares_messaging` block below.
use crate::api::ProcessPolicy;
use advance_git::{
    DefaultGitCommitQueue, GitCommitQueue, GitConfigProvider, GitHistoryReader, GitRepoStatus,
    StaticGitConfigProvider, UserCommitLane,
};
use advance_reply_tracker::{
    register_reply_tracker_host_fns_with_suspend_sink,
    register_send_host_fn_with_turn_reply_routing, AwaitSessionManagerImpl,
    ComponentResolutionSink, RunSuspendSink,
};
use advance_runtime::bootstrap::{BootstrapError, RuntimeHost, RuntimeHostBuilder};
use advance_runtime::config::{
    RunBudgetConfig, RuntimeConfig, RuntimeConfigProvider, SecretsConfig,
};
use advance_runtime::register_agent_genui;
use advance_scheduler_auto_loop::DefaultAutoLoopDriver;
use advance_shared_types::agent_tree::{
    AgentId, AgentKind, AgentNode, AgentStatus, AgentTreeReader, AgentTreeSnapshot, Capability,
};
use advance_shared_types::await_session::AwaitSessionRef;
use advance_shared_types::capability::CapParams;
use advance_shared_types::inference::{InferenceBackendPort, MeshInferenceDispatch};
use advance_shared_types::repetition::{OutputHash, RepetitionDecision, ToolCallSignature};
/// Only the `test-support` composition witness takes an injected SSRF guard; in a plain build
/// the import would be unused, and CI compiles the production binary under `-D warnings`.
#[cfg(feature = "test-support")]
use advance_shared_types::security_validator::SsrfGuard;
use advance_shared_types::security_validator::{HttpRequest, HttpResponse, RedirectCheck};
use advance_shared_types::traits::{
    EventBusEmit, GrantCheck, HttpStreamingChain, LeakDetector, RepetitionGuardCheck, RunBudget,
    ToolsGrantReader,
};
use cap_fs::{
    register_agent_fs_with_maintainer, Adv003GitSync, AtomicWriter, DefaultAtomicWriter,
    DefaultVirtualPathResolver, GitFileHistoryProvider, GitSync, GitVcsReadPort, MetaMaintainer,
    MetaSchemaLoader, OperatorFiles, OperatorFilesConfig, OperatorLimits, VirtualPathResolver,
};
use cap_grant::{
    register_agent_grant, register_cap_grant, AgentGrantBundle, AutoDenyResolver,
    BudgetCheckResolver, CapGrantError, CapGrantHandles, ChannelApprovalDecision,
    ChannelApprovalError, ChannelApprovalPort, ChannelApprovalRequest, ChannelResolver,
    GrantApprovalIntake, GrantStore, ParentApprovalResolver, PresetRegistry, Resolver,
    ResolverChain, SubsetAutoApproveResolver, SubsetValidator, SubsetValidatorImpl,
    ToolsGrantReaderImpl,
};
use cap_http::{
    DefaultHttpSecurityChain, DefaultLeakDetector, DefaultPromptInjectionHelpers, DefaultSsrfGuard,
    ExecutorError, HttpExecutor,
};
use cap_lifecycle::spawn::{SpawnChildConfig, SpawnerSubsetGate};
use cap_lifecycle::{
    register_agent_checkpoints, register_agent_decomposition, register_agent_spawn, AgentTreeStore,
    BuiltinTemplateRegistry, DefaultCheckpointController, DefaultDecompositionStore,
    DefaultRollbackController, DefaultSpawner, SpawnError, SpawnObserver, Spawner,
    WorkspaceFileResidentPolicy, RESERVED_AGENT_IDS,
};

use crate::api::{log_keys, Admission, ClientApiOptions, ComposeError};
use crate::compose_log::LogHandle;
use crate::effective_capabilities::{EffectiveCapabilities, EffectiveSubsetGate};
use crate::extension::{CxParts, ExtensionSet, SecretPlan};
// Pack lane P1: the composition-root pack wiring (ONE rescanned pack
// registry + the chained built-in ∪ pack template resolver + the evaluator resolver).
use crate::pack_wiring::{build_pack_wiring, PackWiring};
use crate::perchild_daemon::{KeyResolver, PerChildLoopManager};
use crate::progress_lifecycle_activation::{
    activate_progress_lifecycle, ProgressLifecycleActivation,
};
use crate::progress_lifecycle_bootstrap::{
    bootstrap_progress_lifecycle, ProgressLifecycleBootstrapStaging,
};
use crate::reply::ReplyRegistry;
use advance_scheduler_auto_loop::EvaluatorResolver;
use advance_shared_types::web_search::WebRunMode;
use cap_lifecycle::templates::TemplateResolver;
use cap_llm::{register_agent_llm_with_turn_cost, LlmGateway, LlmGatewayVlm, VlmExtractor};
use cap_memory::{
    register_agent_memory_with_rollback, L6CursorStore, MemoryGitRestore, MemoryStore,
    PersistError, DEFAULT_MAX_ACTIVE_PER_AGENT,
};
use cap_secrets::{
    register_agent_secrets, register_agent_secrets_with_policy, CallerDependencyPolicy,
    DeclaredDependencyPolicy, DefaultEntryProvider, SecretError, SecretStorage, SecretStore,
};
use cap_skills::provider::{SingleAgentSkillStoreProvider, SkillStoreProvider};
use cap_tools::web::{
    agent_tool_infos, CompositeToolRegistry, EvidenceIdStore, FixtureProvider, HostToolRegistry,
    OfflineDenyingGrantCheck, WebFamilyConfig, WebFamilyDispatcher, WebFamilyParts,
};
use cap_tools::{
    register_agent_tools_for_web, register_agent_tools_with_guard, LazyRegistryConfig,
    LazyToolRegistry, ToolRegistry,
};
use zeroize::Zeroizing;

/// Slice AG placeholder agent id. Future agent-loader slices (BS-2/BS-3) own
/// real agent identities. Shared by cap-grant's grantee, the cap-fs default
/// agent-tree root, the cap-skills single-agent provider, and cap-llm's
/// default agent id so the bootstrap surfaces a single coherent default agent.

/// Build the production supervised cap-grant resolver chain.
///
/// The production composition injects the live run budget before parent/channel
/// approval, so exhausted session runs deny at `BudgetCheck` instead of drifting
/// to the terminal `AutoDeny`. Parent approval currently has no backend in the
/// CLI path, so it abstains and leaves Channel as the next decision leg. Until an
/// operator-facing approval backend is wired, the default Channel port fails
/// closed with an explicit channel-approval-unavailable denial.
/// S4 (2026-07-29): install the live-streaming path on the production gateway.
///
/// Extracted so the composition itself is witnessable: `cli`'s composition-root
/// test asserts that the gateway this function returns reports
/// `has_live_streaming()`. Deleting the call (how both earlier S4 attempts were
/// withdrawn) is exactly what that test catches — with the WIT stream path now
/// live-ONLY, an unwired production gateway would fail every `stream()` call.
pub fn install_live_streaming(
    gateway: LlmGateway,
    streaming_chain: Arc<dyn HttpStreamingChain>,
    decoded_detector: Arc<dyn LeakDetector>,
) -> LlmGateway {
    gateway.with_live_streaming(streaming_chain, decoded_detector)
}

/// The name the user sees when this daemon first registers with Sign in with ChatGPT.
const CHATGPT_SIGN_IN_APP_NAME: &str = "Advance Agents";

/// What the extensions contributed to the gateway (CONTRACT-244 D2(b)), already
/// validated and wrapped in containment adapters. [`GatewayInference::none`] is
/// plain OSS: empty claims, no mesh dispatch, an empty catalog, and
/// `config.current()` as the provider snapshot.
pub(crate) struct GatewayInference {
    pub claims: BTreeMap<String, Arc<dyn InferenceBackendPort>>,
    pub mesh_dispatch: Option<Arc<dyn MeshInferenceDispatch>>,
    pub catalog: Arc<cap_llm::ModelProfileCatalog>,
    pub snapshot: Option<Arc<RuntimeConfig>>,
    pub processes: ProcessPolicy,
}

impl GatewayInference {
    pub(crate) fn none() -> Self {
        Self {
            claims: BTreeMap::new(),
            mesh_dispatch: None,
            catalog: Arc::new(cap_llm::ModelProfileCatalog::new()),
            snapshot: None,
            processes: ProcessPolicy::Allow,
        }
    }
}

/// THE production LLM-gateway constructor (CONTRACT-244 D2(b)). The
/// composition root has no other path to a gateway, so a test that calls the public
/// [`build_llm_gateway`] shim with stub collaborators witnesses the real wiring:
/// deleting `install_live_streaming` here fails that test, and deleting the CALL to
/// this function fails to compile.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_llm_gateway_with(
    config: Arc<dyn RuntimeConfigProvider>,
    chain: Arc<dyn advance_shared_types::security_validator::HttpSecurityChain>,
    streaming_chain: Arc<dyn HttpStreamingChain>,
    decoded_detector: Arc<dyn LeakDetector>,
    budget: Arc<dyn RunBudget>,
    event_bus: Arc<dyn EventBusEmit>,
    repetition: Arc<dyn RepetitionGuardCheck>,
    default_agent_id: String,
    delta_sink: Arc<dyn advance_shared_types::traits::LlmDeltaSink>,
    // Lane agent-llm-policy: the per-agent `llm:` policy source. `None` = not wired (every
    // request on the default path; `LlmGateway::has_agent_policy()` answers false).
    agent_policy: Option<Arc<dyn cap_llm::AgentLlmPolicySource>>,
    // The credential source of `auth-source: chatgpt-oauth` entries (the daemon's ONE sign-in
    // object). `None` = not wired: such an entry fails before dispatch and
    // `LlmGateway::has_credential_source()` answers false.
    credential_source: Option<Arc<dyn cap_llm::ProviderCredentialSource>>,
    inference: GatewayInference,
) -> Arc<LlmGateway> {
    let GatewayInference {
        claims,
        mesh_dispatch,
        catalog,
        snapshot,
        processes,
    } = inference;
    let boot = snapshot.unwrap_or_else(|| config.current());
    struct BootSidecar {
        id: String,
        command: String,
        args: Vec<String>,
        handoff: advance_shared_types::inference::SidecarHandoff,
        child: Arc<cap_llm::SupervisedChild>,
    }
    let mut booted: Vec<BootSidecar> = Vec::new();
    let mut registry = advance_shared_types::inference::InferenceBackendRegistry::new();
    for p in boot.llm_providers.iter() {
        if p.backend_class != advance_runtime::config::InferenceBackendClass::Local {
            continue;
        }
        let Some(sc) = p.sidecar.as_ref() else {
            let port: Arc<dyn InferenceBackendPort> = match claims.get(&p.id) {
                Some(c) => Arc::clone(c),
                None => Arc::new(advance_shared_types::inference::NotWiredInferenceBackend),
            };
            registry.insert(p.id.clone(), port);
            continue;
        };
        let sup = cap_llm::backend_local::ProcessSupervisor {
            command: sc.command.clone(),
            args: sc.args.clone(),
        };
        match sup.spawn_with_policy(processes) {
            Ok((handoff, child)) => {
                let child = Arc::new(child);
                booted.push(BootSidecar {
                    id: p.id.clone(),
                    command: sc.command.clone(),
                    args: sc.args.clone(),
                    handoff: handoff.clone(),
                    child: Arc::clone(&child),
                });
                registry.insert(
                    p.id.clone(),
                    Arc::new(cap_llm::backend_local::SidecarClient {
                        policy: Arc::new(cap_http::DefaultLocalInferenceTransport),
                        supervisor: Arc::new(cap_llm::backend_local::OwnedHandoffSupervisor {
                            handoff,
                            child,
                        }),
                        provider_id: p.id.clone(),
                        embedding_model: p.embedding_model.clone(),
                    }),
                );
            }
            Err(e) => {
                registry.insert(
                    p.id.clone(),
                    Arc::new(cap_llm::backend_local::FailedSpawnBackend {
                        reason: e.to_string(),
                    }),
                );
            }
        }
    }
    // ADR 2026-09-28 `agent-cli`: one per-request vendor-CLI port per entry. The scratch root
    // is per user + daemon; each call gets its own 0700 subdirectory.
    for p in boot.llm_providers.iter() {
        let (advance_runtime::config::InferenceBackendClass::AgentCli, Some(spec)) =
            (p.backend_class, p.agent_cli.as_ref())
        else {
            continue;
        };
        registry.insert(
            p.id.clone(),
            Arc::new(
                cap_llm::AgentCliBackend::new(
                    spec.clone(),
                    p.id.clone(),
                    cap_llm::backend_cli::default_work_root().join(&p.id),
                )
                .with_process_policy(processes),
            ),
        );
    }
    for p in boot.llm_providers.iter() {
        if p.backend_class != advance_runtime::config::InferenceBackendClass::MeshRemote {
            continue;
        }
        registry.insert(
            p.id.clone(),
            Arc::new(cap_llm::MeshRemoteAdapter {
                dispatch: mesh_dispatch.clone().unwrap_or_else(|| {
                    Arc::new(advance_shared_types::inference::NotWiredMeshInferenceDispatch)
                }),
                provider_id: p.id.clone(),
                embedding_model: p.embedding_model.clone(),
                target_device_id: p.device_id.clone().unwrap_or_default(),
            }),
        );
    }
    let mut gateway = LlmGateway::new(
        config,
        chain,
        budget,
        event_bus,
        repetition,
        default_agent_id,
    )
    .with_delta_sink(delta_sink)
    .with_inference_backends(registry)
    .with_shared_catalog(catalog);
    for started in booted {
        gateway.remember_sidecar(
            started.id,
            started.command,
            started.args,
            started.handoff,
            started.child,
        );
    }
    if let Some(policy) = agent_policy {
        gateway = gateway.with_agent_policy(policy);
    }
    if let Some(source) = credential_source {
        gateway = gateway.with_credential_source(source);
    }
    Arc::new(install_live_streaming(
        gateway,
        streaming_chain,
        decoded_detector,
    ))
}

/// Public shim, signature unchanged: the gateway with no extension contribution.
/// The MODULE-009-AC-20 composition-root witness calls this; the body lives in
/// [`build_llm_gateway_with`].
#[allow(clippy::too_many_arguments)]
pub fn build_llm_gateway(
    config: Arc<dyn RuntimeConfigProvider>,
    chain: Arc<dyn advance_shared_types::security_validator::HttpSecurityChain>,
    streaming_chain: Arc<dyn HttpStreamingChain>,
    decoded_detector: Arc<dyn LeakDetector>,
    budget: Arc<dyn RunBudget>,
    event_bus: Arc<dyn EventBusEmit>,
    repetition: Arc<dyn RepetitionGuardCheck>,
    default_agent_id: String,
    delta_sink: Arc<dyn advance_shared_types::traits::LlmDeltaSink>,
    agent_policy: Option<Arc<dyn cap_llm::AgentLlmPolicySource>>,
    credential_source: Option<Arc<dyn cap_llm::ProviderCredentialSource>>,
) -> Arc<LlmGateway> {
    build_llm_gateway_with(
        config,
        chain,
        streaming_chain,
        decoded_detector,
        budget,
        event_bus,
        repetition,
        default_agent_id,
        delta_sink,
        agent_policy,
        credential_source,
        GatewayInference::none(),
    )
}

pub fn build_grant_resolver_chain(
    validator: Arc<dyn SubsetValidator>,
    run_budget: Arc<dyn RunBudget>,
    channel_approval: Option<Arc<dyn ChannelApprovalPort>>,
) -> ResolverChain {
    let channel: Box<dyn Resolver> = match channel_approval {
        Some(port) => Box::new(ChannelResolver::with_approval_port(port)),
        None => Box::new(ChannelResolver::new()),
    };
    ResolverChain::new(vec![
        Box::new(SubsetAutoApproveResolver::new(validator)) as Box<dyn Resolver>,
        Box::new(BudgetCheckResolver::with_budget(run_budget)),
        Box::new(ParentApprovalResolver::new_abstain()),
        channel,
        Box::new(AutoDenyResolver::new()),
    ])
}

#[derive(Debug, Default)]
pub struct UnavailableChannelApprovalPort;

impl ChannelApprovalPort for UnavailableChannelApprovalPort {
    fn decision(&self, _request_id: &str) -> ChannelApprovalDecision {
        ChannelApprovalDecision::Pending
    }

    fn request_approval(
        &self,
        _request: ChannelApprovalRequest,
    ) -> Result<(), ChannelApprovalError> {
        Err(ChannelApprovalError::new(
            "CLI channel approval backend unavailable",
        ))
    }
}

pub fn default_channel_approval_port() -> Arc<dyn ChannelApprovalPort> {
    Arc::new(UnavailableChannelApprovalPort)
}

/// Build the production host-side operator approval intake (CONTRACT-123,
/// MODULE-013 AC-24). The returned `Arc` is injected BOTH as the resolver
/// chain's [`ChannelApprovalPort`] (so a parked `grant-decision::pending` routes
/// through it and the requester's retry observes the operator's
/// approve/deny/narrow) AND exposed via [`WiringHandles::grant_approval_intake`]
/// for the MODULE-020 console (and the same-Arc production-composition witness).
/// This replaces the fail-closed [`UnavailableChannelApprovalPort`] in the wired
/// chain; the Channel leg now parks pending (awaiting operator) — the
/// spec-intended supervised "Auto-try → human" flow.
pub fn build_grant_approval_intake(
    store: Arc<GrantStore>,
    validator: Arc<dyn SubsetValidator>,
    presets: Arc<PresetRegistry>,
    event_bus: Arc<dyn EventBusEmit>,
) -> Arc<GrantApprovalIntake> {
    Arc::new(GrantApprovalIntake::new(
        store, validator, presets, event_bus,
    ))
}

/// Preview-read byte cap for cap-fs `read` (truncates large file previews).
const FS_PREVIEW_MAX_BYTES: usize = 4096;

/// Per-`tool.wasm` size cap for the L2 skill-tool bridge (mirrors cap-skills'
/// `MAX_TOOL_WASM_BYTES`). A larger sidecar is skipped so one malformed/huge file
/// never bloats the boot registry.
pub(crate) const MAX_SKILL_TOOL_WASM_BYTES: u64 = 16 * 1024 * 1024;

/// Upper bound on `.agent/skills/` directory ENTRIES SCANNED at boot (and hence on
/// skill tools registered) — bounds the O(N) boot-time stat/read I/O over a
/// pathological skills dir (mirrors context_wiring's `MAX_VISIBLE_SKILLS`). Far above
/// any realistic active-skill count.
const MAX_SKILL_TOOLS: usize = 256;

/// Read a REGULAR file ≤ `max_bytes` as bytes, rejecting symlink / FIFO / dir /
/// socket / device / oversize via a `symlink_metadata` STAT-BEFORE-OPEN (lstat: does
/// NOT follow a symlink and does NOT open — so a planted symlink or named pipe at the
/// sidecar path is rejected without a symlink-follow or a blocking `open`, so boot
/// cannot hang). `None` on any hazard. Mirrors cli `context_wiring::read_regular_capped`
/// (the same disclosed residual: a host-side TOCTOU race-swap to a FIFO between the stat
/// and the open — the cap-skills out-of-scope host-compromise trust level).
pub(crate) fn read_regular_capped_bytes(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Wave-14 (SYS-AC-080) — the L2 skill→tool-registry bridge.
///
/// Registers each materialized skill's `tool.wasm` sidecar into the production
/// [`LazyToolRegistry`] under the PRD §12.4.4 canonical id `skill::{name}`, so a
/// `tools`-declaring agent can invoke a skill-bundled tool at L2 through the wired
/// system. `skills_agent_root` is the cap-skills provider agent root (the same value
/// `wire_capabilities` block 5c computes as `workspace.join(".agent")`); the cap-skills
/// layout appends `.agent/skills` beneath it.
///
/// Uses a BOUNDED, symlink-safe directory walk of `<skills_agent_root>/.agent/skills/`
/// — NOT cap-skills `list_active`, whose `read_active` does unbounded `read_to_string`
/// on `SKILL.md`/`.meta.yaml` (a boot-liveness hazard the cli `DiskSkillSummaryReader`
/// already avoids for exactly this directory). Only real subdirectories (symlink-safe
/// `DirEntry::file_type`) are skill dirs; each `{name}/tool.wasm` is read via a
/// stat-before-open regular-file/size gate ([`read_regular_capped_bytes`]), so a
/// FIFO/device/oversized/symlinked sidecar — or a missing one (a skill with no
/// executable) — is skipped without a blocking read. `register_binary` is lazy
/// (validate/describe deferred to first invoke), so a malformed sidecar never blocks
/// boot; it surfaces as a `tool-error` at invoke time. Bounded at `MAX_SKILL_TOOLS`.
///
/// Boot-time scan over already-materialized skills (the shipped single-agent path; a
/// dynamic first-L2-reference miss-hook is future work, MODULE-017 §3.6 W14). Fail-soft:
/// an absent/unreadable skills dir → 0. Returns the number of skill tools registered.
pub async fn register_skill_tools(registry: &LazyToolRegistry, skills_agent_root: &Path) -> usize {
    let skills_root = skills_agent_root.join(".agent/skills");
    let entries = match std::fs::read_dir(&skills_root) {
        Ok(e) => e,
        // Absent / unreadable skills dir → nothing to register.
        Err(_) => return 0,
    };
    let mut registered = 0usize;
    for (visited, entry) in entries.flatten().enumerate() {
        // Hard bound on directory ENTRIES SCANNED (not just successful registrations):
        // a pathological `.agent/skills/` full of skipped entries (no `tool.wasm`,
        // non-regular, oversized) can't force an unbounded boot-time stat/read sweep.
        if visited >= MAX_SKILL_TOOLS {
            break;
        }
        // Only a real subdirectory is a skill dir. `DirEntry::file_type` does NOT follow
        // symlinks, so a symlink-to-dir planted as a skill entry is skipped.
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let Some(skill_id) = entry.file_name().to_str().map(str::to_string) else {
            continue; // non-UTF-8 dir name → not a valid skill id
        };
        // Parity with cap-skills' write-side name discipline (`security_scan::validate_skill_name`,
        // the `^[a-z0-9][a-z0-9_-]{0,63}$` gate EVERY skill-write path enforces): a dir whose name
        // escapes that regex could not have been produced through a validated materialize, so skip
        // it. Defense-in-depth, not a correctness fix — the id is only a registry HashMap key (never
        // a path) — but it keeps the `skill::{name}` namespace consistent with the rest of cap-skills.
        if cap_skills::security_scan::validate_skill_name(&skill_id).is_err() {
            continue;
        }
        // Stat-before-open bounded read of the sidecar: a missing / non-regular (FIFO /
        // device / dir) / symlinked / oversized `tool.wasm` is skipped without a read, so
        // boot can never hang or bloat. A skill carrying no executable simply has no file.
        let Some(bytes) =
            read_regular_capped_bytes(&entry.path().join("tool.wasm"), MAX_SKILL_TOOL_WASM_BYTES)
        else {
            continue;
        };
        registry
            .register_binary(format!("skill::{skill_id}"), bytes)
            .await;
        registered += 1;
    }
    registered
}

/// Errors from [`wire_capabilities`]. Encloses BootstrapError (re-emitted
/// from `RuntimeHostBuilder::build`), EventBusError, CapGrantError, the
/// master-key load failure (BS-1), and the agent-tree construction failure
/// (BS-1 cap-fs) so CLI callers can map each variant to the appropriate exit
/// code.
#[derive(Debug)]
pub enum CliWiringError {
    Bootstrap(BootstrapError),
    EventBus(EventBusError),
    CapGrant(CapGrantError),
    /// BS-1: master-key load failed (env var unset / not 64 hex chars /
    /// keychain error). Replaces the Slice-AG `[0u8; 32]` placeholder, which
    /// never failed.
    MasterKey(SecretError),
    /// CONTRACT-215/216 journal/factory bootstrap failed before EventBus or
    /// runtime visibility. The wrapped error is a fixed, non-sensitive code.
    ProgressLifecycle(&'static str),
    /// The single channel runtime could not be staged before joint activation.
    /// Carries the existing boot-validation diagnostic from channels_boot.
    ChannelRuntime(String),
    /// BS-1: cap-fs agent-tree construction failed (`AgentTreeStore::new` or
    /// `insert_root`).
    AgentTree(SpawnError),
    /// WS-A: opening the on-disk `FileSecretStorage`
    /// (`<ws>/.advance/secrets.json`) failed — unreadable / corrupt / unknown
    /// file version. Wrapped as `SecretError::Storage`.
    SecretStorage(SecretError),
    /// Backbone Step 3: opening the persistent `MemoryStore` rooted at
    /// `<ws>/.agent/memory` failed (unreadable / corrupt knowledge.jsonl line).
    /// Constructed in step 2c BEFORE the EventBus exists, so a failure leaks no
    /// background tasks (same fail-closed discipline as MasterKey/SecretStorage).
    MemoryStore(PersistError),
    /// Wave-7 Lane B (2026-06-22): the `channels.notify` auto-loop notify-sink
    /// install (`build_auto_loop_driver_with_channel_notify`) rejected the config
    /// (unsupported adapter / empty url-template / empty conversation_id). Fires
    /// AFTER the EventBus + cap-grant are constructed but BEFORE `builder.build()`,
    /// so the step-4b error path drops cap-grant (it holds bus clones) then shuts
    /// the EventBus down (no leaked actor tasks). Carries the already-formatted
    /// reason string.
    AutoNotify(String),
    /// Wave-22 (autoloop-integ): the `install_auto_loop_integration` augment
    /// (feeding the auto driver the real CostTrackerQuery + a ResultsWriter via
    /// `Arc::try_unwrap`) failed because the driver `Arc` was already shared —
    /// PROVABLY unreachable here (the augment runs before the round-advancer
    /// clone), but handled fail-CLOSED (drop cap-grant + shut the EventBus)
    /// rather than leaking the actor tasks. Carries the augment's reason string.
    AutoIntegration(String),
    /// Wave-17 Lane 3 (M005-AC-25): the config-declared child-agent hierarchy
    /// (`agents:` block of `.agent/config.yaml`) failed to parse / validate /
    /// materialize at boot. Fires in step 2b AFTER the tree root is inserted but
    /// BEFORE the EventBus exists, so a failure leaks no background tasks (same
    /// fail-closed discipline as AgentTree / MasterKey). Carries the already-formatted
    /// reason (the `AgentConfigError` / `BootstrapError` Display).
    ConfigTree(String),
    /// Pack lane P1: the boot-time pack wiring failed — the packs dir
    /// is not a real directory / could not be created, or the registry rescan
    /// rejected `.meta.yaml` / an installed pack (fail-closed: a tampered pack
    /// must not be silently ignored). Fires BEFORE the EventBus exists, so a
    /// failure leaks no background tasks.
    Pack(crate::pack_wiring::PackWiringError),
}

impl std::fmt::Display for CliWiringError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliWiringError::Bootstrap(e) => write!(f, "bootstrap failure: {e}"),
            CliWiringError::EventBus(e) => write!(f, "event-bus init failure: {e:?}"),
            CliWiringError::CapGrant(e) => write!(f, "cap-grant init failure: {e:?}"),
            CliWiringError::MasterKey(e) => write!(f, "master-key load failure: {e}"),
            CliWiringError::ProgressLifecycle(code) => {
                write!(f, "progress lifecycle bootstrap failure: {code}")
            }
            CliWiringError::ChannelRuntime(reason) => {
                write!(f, "channel runtime bootstrap failure: {reason}")
            }
            CliWiringError::AgentTree(e) => write!(f, "cap-fs agent-tree init failure: {e:?}"),
            CliWiringError::SecretStorage(e) => write!(f, "secret-store init failure: {e}"),
            CliWiringError::MemoryStore(e) => write!(f, "memory-store init failure: {e}"),
            CliWiringError::AutoNotify(m) => write!(f, "auto notify-channel wiring failure: {m}"),
            CliWiringError::AutoIntegration(m) => {
                write!(f, "auto-loop integration wiring failure: {m}")
            }
            CliWiringError::ConfigTree(m) => {
                write!(f, "agent-tree config materialization failure: {m}")
            }
            CliWiringError::Pack(e) => write!(f, "pack wiring failure: {e}"),
        }
    }
}

impl std::error::Error for CliWiringError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CliWiringError::Bootstrap(e) => Some(e),
            // EventBusError / CapGrantError / SpawnError do not (yet) implement
            // std::error::Error uniformly; surface the Display form in the
            // parent's message.
            CliWiringError::EventBus(_) => None,
            CliWiringError::CapGrant(_) => None,
            // SecretError implements std::error::Error (cap-secrets error.rs).
            CliWiringError::MasterKey(e) => Some(e),
            CliWiringError::ProgressLifecycle(_) => None,
            CliWiringError::ChannelRuntime(_) => None,
            CliWiringError::AgentTree(_) => None,
            CliWiringError::SecretStorage(e) => Some(e),
            // PersistError implements std::error::Error (cap-memory persistence.rs).
            CliWiringError::MemoryStore(e) => Some(e),
            // String-only reason (already formatted at the call site); no inner source.
            CliWiringError::AutoNotify(_) => None,
            CliWiringError::AutoIntegration(_) => None,
            // String-only reason (AgentConfigError / BootstrapError formatted at the
            // call site); no inner source.
            CliWiringError::ConfigTree(_) => None,
            // PackWiringError implements std::error::Error (pack_wiring.rs).
            CliWiringError::Pack(e) => Some(e),
        }
    }
}

/// Aux handles produced by [`wire_capabilities`]. Held by the composition (or
/// test callers) for the lifetime of the runtime; the composition takes the
/// stoppable ones out at shutdown and stops them in order (the concrete
/// `Arc<EventBus>` is the one it shuts down, `EventBus::shutdown_shared`).
///
/// All other provider state (the real `SecretStore`, the cap-fs resolver +
/// `AgentTreeStore`, the cap-memory store, the cap-llm gateway, the cap-tools
/// registry) is owned by the `HostFunctionSpec` handlers held inside the
/// `RuntimeHost`'s `HostRegistry`, so no extra handle fields are needed here.
pub struct WiringHandles {
    /// The root agent's immutable id (UUID; the cap-layer / persistence key).
    pub root_agent_id: String,
    /// The root agent's mailbox / serve key (`agent:<handle>`).
    pub root_mailbox_id: String,
    /// Cycle-free mid-turn cancellation & pause registry (`CONTRACT-259`), shared across
    /// root + child serve loops, `LlmGateway`, `LazyToolRegistry`, `RunManager`, and `AgentAdminAdapter`.
    pub turn_control: Arc<advance_scheduler::TurnControlRegistry>,
    pub cap_grant: CapGrantHandles,
    /// Tee slice T3 (ADR 2026-07-22 D5): the turn-end reap handle over cap-llm's
    /// stream registry. `Some` whenever the LLM gateway was registered. `start.rs`
    /// composes it into BOTH turn-observer paths — the root fan-out and the
    /// per-child serve loop — or served child turns silently never reap.
    pub llm_stream_reaper: Option<Arc<cap_llm::AgentStreamReaper>>,
    /// Wave-23 `perchild-daemon-1` seam (d): the per-child serve-loop manager
    /// (attached as the spawner's observer). `Some` when messaging+tree are wired.
    /// `start.rs` binds its runtime post-build and drains its loops at shutdown.
    pub perchild_manager: Option<Arc<PerChildLoopManager>>,
    /// W24 `perchild-daemon-2` seam (f): the shared crash-cascade sink (built when
    /// messaging+tree are wired; resolves the crashing agent's parent dynamically).
    /// Each spawned child loop gets it via `PerChildLoopManager::with_crash_sink`;
    /// `start.rs` attaches it to the ROOT loop. `Some` iff `perchild_manager` is `Some`.
    pub crash_cascade_sink: Option<Arc<dyn advance_scheduler::hook::CrashCascadeSink>>,
    /// W24 seam (f): the per-agent circuit-breaker→mailbox-freeze subscriber over the
    /// shared messaging store (breaker-open freezes a served child's mailbox → pauses
    /// ingress; close unfreezes). Retained for the daemon lifetime — its `Drop` aborts
    /// the task. `Some` iff the messaging store is wired.
    pub breaker_subscriber: Option<advance_messaging::BreakerSubscriber>,
    /// m013-intake (AC-24): the host-side operator approval intake (CONTRACT-123),
    /// wired as the production Channel resolver's `ChannelApprovalPort`. `Some` iff
    /// `.agent/config.yaml` declares `grant` (same gate as the agent-grant WIT
    /// registration). MODULE-020's console drives its operator API
    /// (list_pending / approve / deny / narrow / revoke / apply_preset); a parked
    /// pending decision routes through it and the CONTRACT-120 retry observes the
    /// operator's decision. `None` when `grant` is not declared.
    pub grant_approval_intake: Option<Arc<GrantApprovalIntake>>,
    pub event_bus: Arc<EventBus>,
    pub event_bus_dyn: Arc<dyn EventBusEmit>,
    /// Slice m019-readapi (CONTRACT-185 / MODULE-019-AC-23): the host-side event
    /// READ surface (`ObservabilityReadApi`), derived from the SAME production
    /// `EventBus` registered here. `Some` for the production async bus; would be
    /// `None` only if the bus were synchronous. MODULE-020 (Wave-25) consumes this
    /// to project client-safe live/historical event views. Holds internal clones
    /// (pool/broadcaster/clock), NOT an `Arc<EventBus>`, so it does not perturb the
    /// `event_bus` refcount / shutdown path.
    pub observability_read_api: Option<Arc<dyn ObservabilityReadApi>>,
    /// CONTRACT-218 external-anchor/keyring/role custody. Held for the daemon
    /// lifetime so a second composition cannot acquire the same workspace.
    pub contract218_runtime: Option<crate::contract218_bootstrap::Contract218Runtime>,
    /// Durable, payload-free persisted identity sidecar used to authenticate
    /// public history reconstruction across daemon restarts.
    pub observation_carrier_store:
        Option<Arc<crate::observation_carriers::ObservationCarrierStore>>,
    /// CONTRACT-219 structured EventBus boundary, also shared by component
    /// submission so newly published sources become visible atomically.
    pub contract219_projector:
        Option<Arc<crate::observation_projection::Contract219EventProjector>>,
    /// Loopback-only public Client API + embedded Web Console. The server owns
    /// the exact C219 history/grant adapters and exposes its OS-selected address
    /// for local discovery and acceptance witnesses.
    pub client_api_server: Option<advance_client_api::ClientApiServer>,
    /// Teardown owner of the one per-repo queue. `Some` when `fs ∨ skills ∨ files_served`
    /// and the workspace is a git repo.
    pub git_queue_owner: Option<Arc<DefaultGitCommitQueue>>,
    /// Periodic loose-object pack task (`advance_git::GcTask`). Active whenever `git_queue_owner`
    /// is present; signals shutdown and deregisters its canonical repo path on drop.
    pub git_gc_task: Option<advance_git::GcTask>,
    /// Agent-facing queue (L6 / child contexts). `Some` iff `fs ∨ skills` (today's gate).
    pub git_queue: Option<Arc<DefaultGitCommitQueue>>,
    /// Operator files core. `Some` when files are served and `OperatorFiles::open` succeeded.
    pub files_core: Option<Arc<OperatorFiles>>,
    /// Shared `.meta.yaml` maintainer. Hoisted for fs homes and for files-served non-fs homes.
    pub meta_maintainer: Option<Arc<MetaMaintainer>>,
    /// Vault maintenance coordinator (one-click legacy reconciliation + background LLM/VLM
    /// description enrichment). Unregistered and cancelled automatically on drop.
    pub vault_maintenance: Option<crate::vault_maintenance::VaultMaintenanceRegistration>,
    /// Git-family PR-1: the workspace repository's state after the compose-time
    /// bootstrap (`advance_git::ensure_workspace_repo`). `Ready` on every initialized
    /// workspace (a missing `.git` is created); `NotMain` / `Unreadable` are reported
    /// (log + `/client/git/status` + `/client/health`), never "fixed".
    pub git_repo_status: GitRepoStatus,
    /// Phase-3 kickoff (2026-06-06): the live per-session `RunManager`, wired to
    /// the EventBus's `CostTracker` (`with_cost_tracker(bus.cost_tracker_query())`).
    /// Its `budget()` handle is already inside the cap-llm gateway; this handle is
    /// threaded into the agent loop so the session-run producer + per-turn
    /// `complete_round` run under the same manager. Held for the runtime lifetime.
    pub run_manager: Arc<RunManager>,
    /// Wave-24 `req270-sink`: the composition-root `AwaitSessionManagerImpl` (the
    /// messaging await manager, `Some` iff `declares_messaging`). Exposed so the
    /// composition-root witness (`cli/tests/run_completion_sink_wiring.rs`) can park
    /// a `ComponentFinished` await on the SAME manager the composed CONTRACT-184
    /// `RunCompletionSink` resolves, then drive `complete_run` over `run_manager` —
    /// an anti-fake-green witness that the sink is ATTACHED at the composition root
    /// (NOT a test-constructed `RunManager`).
    pub await_manager: Option<Arc<AwaitSessionManagerImpl>>,
    /// Stage-D (2026-06-19): the MODULE-015 auto-loop driver, shared with the
    /// RunManager's `RoundAdvancer` (as its `AutoStateReader`). `Some` iff the
    /// workspace is a git repo. Held so the Auto-mode start path
    /// (`auto_wiring::start_auto_session`) can `start` sessions + `register_run`;
    /// the harvest additionally registers it as a `SchedulerExtension` + drives
    /// the tick loop. `None` on a non-repo workspace (degraded — no auto mode).
    pub auto_loop_driver: Option<Arc<DefaultAutoLoopDriver>>,
    /// Phase-3 kickoff: the per-run budget caps (from `RuntimeConfig.run-budget`)
    /// the session run is minted with.
    pub run_config: RunConfig,
    /// Backbone Step 2 (2026-06-07): an Arc clone of the cap-llm `LlmGateway`
    /// (the SAME instance the `AgentLlmGenerateHandler` reads — its per-agent
    /// assembled-context store is shared across clones). `Some` iff `.agent/config.yaml`
    /// declares `llm`. The composition root uses it to build the
    /// `PublishingContextAssembler` seam so the assembled layered context feeds the
    /// guest's `generate`. `None` → no LLM, no seam (MinimalContextAssembler default).
    pub llm_gateway: Option<Arc<LlmGateway>>,
    /// Layer 3 dispatcher (ADR 2026-10-24 S2). `Some` iff `llm` is declared.
    pub callable_dispatcher: Option<Arc<crate::callables::CallableDispatcher>>,
    /// Stage-C MAINLINE harvest pass-3 (2026-06-19): the REAL `cap_llm::LlmGatewayVlm`
    /// (Step-3 VLM/image description extractor), sharing the SAME `HttpSecurityChain` +
    /// `RuntimeConfigProvider` as `llm_gateway`. `Some` iff `.agent/config.yaml` declares
    /// `llm` (built alongside the gateway). The composition root threads it into
    /// `build_live_post_processor`, which installs the `VlmDescriptionIndexer` into the
    /// live post-processor's Step-3. `None` → no description indexing (the pre-pass-3
    /// trace-only Step-3 no-op). A non-Bearer provider degrades gracefully at call time.
    pub vlm_extractor: Option<Arc<dyn VlmExtractor>>,
    /// B1 backbone (2026-06-09, ADVERSARIAL-r7 fix): the SAME `Arc<MemoryStore>`
    /// registered for the WIT remember/recall/forget/recall-at handlers, shared
    /// with the context-assembler composition root so the real `KnowledgeMapReader`
    /// reads the SAME store — NOT a second `MemoryStore::open()` (which would
    /// re-hydrate the full active set into a second cache + open a second handle
    /// over the same dir). `Some` iff `.agent/config.yaml` declares `memory`.
    pub memory_store: Option<Arc<MemoryStore>>,
    /// Wave-20 notify production closure: the shared process mailbox store for
    /// messaging-declaring workspaces. `None` iff `messaging` is not declared.
    pub messaging_store: Option<Arc<MailboxStore>>,
    /// Mailbox the Client API messaging provider and the root serve loop share.
    /// Always set: the C216 store when messaging is declared, otherwise a new store.
    pub client_ingress_store: Arc<MailboxStore>,
    /// The one process reply registry shared by the dispatcher, serving loop,
    /// and POST listener. Constructed in the composition root even when C216 is
    /// inactive so the legacy no-messaging path remains available.
    pub reply_registry: Arc<ReplyRegistry>,
    /// The one configured channel runtime. It is staged before joint C215/C216
    /// activation so the typed progress renderer and legacy channel replies use
    /// the exact same HTTP egress allocation.
    pub channel_runtime: Option<Arc<crate::channels_boot::ChannelRuntime>>,
    /// Jointly activated C215/C216 graph. Kept as one private aggregate so all
    /// recovery/provider handles live for the daemon lifetime; sibling
    /// composition modules clone only its least-privilege consumer ports.
    pub(crate) progress_lifecycle: Option<ProgressLifecycleActivation>,
    /// Stage-C SAT-A: the populated `AgentTreeStore` snapshot (the SAME tree the
    /// cap-fs resolver uses), shared with the context-assembler so the live
    /// `# Available Delegates` section reflects the real tree instead of the
    /// hardcoded `EmptyAgentTree`. `Some` iff `.agent/config.yaml` declares `fs`
    /// (the SNAPSHOT is fs-gated; the shared `AgentTreeStore` itself is built for
    /// `declares_fs || declares_messaging`). 011 (Wave-11 Lane B): the spawn host-fns are
    /// now registered over this SAME tree (`register_agent_spawn`, the 5-spawn block
    /// below), so sub-agent spawns DO record `Sub` nodes here. Wave-12 BRIDGED the
    /// colon/bare keying — `assemble()` matches delegates against the agent-id alias
    /// set `[cap_agent_id (bare), msg_agent_id (colon)]`, so a real product-spawned
    /// Sub now surfaces by NAME (SYS-AC-011 stays DEFERRED only for the empty-caps
    /// WIT spawn cap-lift gap — the "with capability summaries" clause).
    pub agent_tree_snapshot: Option<Arc<dyn AgentTreeSnapshot>>,
    /// Agents family (CONTRACT-190 agent CRUD): the shared `AgentTreeStore` itself (`Some` iff
    /// the tree was built), the retained production spawner, and the composed
    /// `AgentAdminAdapter` the Client API serves (`Some` iff tree + spawner exist).
    pub agent_tree: Option<Arc<AgentTreeStore>>,
    pub agent_spawner: Option<Arc<dyn Spawner>>,
    pub agent_admin: Option<Arc<crate::client_api_agents::AgentAdminAdapter>>,
    /// Providers family (lane providers-family): the daemon's LIVE `SecretStore` — the ONE
    /// instance the LLM egress chain resolves keys from (`Some` iff `llm` / `secrets` is
    /// declared, or `mcp` is and one of its server files needs secrets) — and the composed
    /// `WiredProviderAdmin` the Client API serves (always composed; it falls back to
    /// opening the file when no live store exists).
    pub secret_store: Option<Arc<SecretStore>>,
    /// Extension-only store when the home declares neither `secrets` nor `llm`
    /// but an extension asked for one (`SecretPlan::BuildForExtensions`). Views
    /// hold this weakly; the composition drops it with the other stoppers.
    pub extension_secret_store: Option<Arc<SecretStore>>,
    pub provider_admin: Option<Arc<crate::client_api_providers::WiredProviderAdmin>>,
    /// Sign in with ChatGPT: the ONE sign-in object the gateway (as the credential source of
    /// `auth-source: chatgpt-oauth` entries) and the provider admin (the sign-in routes) share.
    /// `Some` iff `llm` is declared.
    pub chatgpt_sign_in: Option<Arc<advance_home::ChatGptSignIn>>,
    /// Wave-12 Lane C: the `DefaultDecompositionStore` (wrapping the SAME shared
    /// `AgentTreeStore`) the decomposition host-fns record into. `start.rs` wraps it
    /// in a `CapDecompositionReader` (with the agent's bare/colon alias set) and
    /// injects it into the assembler so the Tier-2 ⑭ "Active Task Decomposition"
    /// section reads the live decomposition state. `Some` iff the shared tree exists
    /// (`declares_fs || declares_messaging`, same gate as the spawn host-fns);
    /// `None` ⇒ `start.rs` uses `EmptyDecomposition` (no section). (Wave-23 lifted
    /// `"lifecycle"` into `KNOWN_CAPABILITIES` — the SPAWN host-fns are now live for a
    /// declaring guest; the decomposition host-fns remain unexercised by shipped guests.)
    pub decomposition_store: Option<Arc<DefaultDecompositionStore>>,
    /// Stage-C SAT-A: the cap-memory root dir (`<ws>/.agent/memory`, the dir the
    /// shared `MemoryStore` was opened at) — the base for the L2/L3/L4 history
    /// file readers (`{memory_root}/tasks/{task_id}/{turn-index,summary}.yaml`).
    /// `Some` iff `.agent/config.yaml` declares `memory` (mirrors `memory_store`'s
    /// capability gate, so a no-memory-cap agent never gets the history readers).
    pub memory_root: Option<PathBuf>,
    /// The L6 runs of the home and the agents' cursors (`Some` iff `memory` is declared):
    /// one cursor store and one run registry for the root, each child and rollback-memory.
    pub l6: Option<crate::l6_wiring::L6Home>,
    /// skills-J26 reader satellite (2026-06-20): the cap-skills provider root
    /// (`<ws>/.agent`) — the SAME value passed to the registered
    /// `SingleAgentSkillStoreProvider`, single-sourced so the context-assembler's
    /// `DiskSkillSummaryReader` (read path) and the `activate-skill` host-fn (write
    /// path) can never desync. `Some` iff `.agent/config.yaml` declares `skills`
    /// (the same `declares_skills` gate that registers the provider), so a
    /// no-skills-cap agent gets `None` → the assembler's `StubSkillSummary` → no
    /// `# Available Skills` section.
    pub skills_root: Option<PathBuf>,
    /// MODULE-017-AC-22: live skills turn runtime shared between the scheduler
    /// turn boundary and cap-skills host-fn handlers. `Some` iff skills are
    /// declared and the shared git queue exists.
    pub skill_turn_runtime: Option<Arc<cap_skills::SkillTurnRuntime>>,
    /// Wave-12 (SYS-AC-122): the process-global tool-path `RepetitionGuard`
    /// (concrete `Arc`, so the composition root can LATE-BIND the per-agent
    /// `ContextAssembler` via `set_context_assembler` once it is built — the
    /// guard is constructed at Step 7 BEFORE the per-agent assembler exists).
    /// `Some` iff `.agent/config.yaml` declares `tools` (the same `declares_tools`
    /// gate that registers cap-tools); `None` → no tool-path guard to late-bind.
    pub repetition_guard: Option<Arc<RepetitionGuard>>,
    pub tool_registry: Option<Arc<dyn ToolRegistry>>,
    pub web_status: Option<advance_shared_types::web_search::WebRunStatus>,
    pub evidence_ids: Arc<EvidenceIdStore>,
    pub tools_grant_reader: Option<Arc<dyn ToolsGrantReader>>,
    pub web_grant: Option<Arc<dyn GrantCheck>>,
    /// Pack lane P1: the composition-root pack wiring — the ONE
    /// rescanned pack registry, the chained template resolver every spawner
    /// shares, the evaluator resolver the auto-loop driver holds, and the
    /// materializer. Always present (an absent packs dir boots an empty registry).
    pub pack: PackWiring,
    /// Installed packs → the running runtime (schema extensions, presets, skill tools);
    /// re-applied on every install / uninstall. See [`crate::pack_runtime`].
    pub pack_runtime: Arc<crate::pack_runtime::PackRuntime>,
    /// The MCP client and the gate of its `mcp-client` host functions
    /// ([`crate::mcp_wiring`]). `Some` iff `.agent/config.yaml` declares `mcp`. The
    /// composition shuts it down with the loops, which stops the stdio servers;
    /// dropping the last handle does the same.
    pub mcp: Option<Arc<crate::mcp_wiring::McpRuntime>>,
    /// The Client API adapters' worker threads (events, history, run control), so an
    /// owner shutting down can close their queues and join them without blocking.
    pub(crate) adapter_workers: Vec<Arc<dyn crate::client_api_adapters::WorkerControl>>,
    /// The packs-dir poll task (installs made by another process), so an owner
    /// shutting down can stop it; dropped, it ends with the runtime.
    pub(crate) packs_watcher: Option<tokio::task::JoinHandle<()>>,
    /// Extension inference holds, moved into the composition at construction
    /// so they cannot drop inside `drop_graph`.
    pub(crate) extension_holds: Vec<crate::inference::ExtensionHold>,
    /// Stopper for claimed-entry preflight tasks. `Composition::from_graph`
    /// takes it onto `HoldStoppers` so step 1 can drain it.
    pub(crate) claimed_preflight: Option<crate::inference::ClaimedPreflightStopper>,
    /// Orthogonal 4-axis Agent-owned executions reconciler (`CONTRACT-260` / `CONTRACT-261`).
    pub execution_reconciler: Arc<advance_scheduler::execution_reconciler::ExecutionReconciler>,
    /// Shared EventBus -> TriggerBus dispatcher (`CONTRACT-131` / `CONTRACT-260`).
    pub trigger_bus: Arc<advance_scheduler::TriggerBusDispatchImpl>,
    /// Multiplexed webhook router (`/webhooks/{execution_id}`).
    pub webhook_router: Arc<crate::webhook_listener::WebhookRouter>,
    /// Optional out-of-tree sandboxed external contractors manager (`CONTRACT-253..257`).
    pub contractors_manager: Option<Arc<cap_contractors::ContractorsManager>>,
}

#[cfg(feature = "test-support")]
impl WiringHandles {
    /// Narrow production-composition witness seam: clone the already-published
    /// action dispatcher used by root and per-child serve loops.
    pub fn action_dispatcher_for_test(
        &self,
    ) -> Option<Arc<dyn advance_shared_types::mailbox::AgentActionDispatcher>> {
        self.progress_lifecycle
            .as_ref()
            .map(|activation| activation.action_dispatcher.clone())
    }

    /// Narrow production-composition witness seam: clone only the canonical
    /// C216 cost projection from the already-activated graph.
    pub fn turn_cost_attribution_for_test(
        &self,
    ) -> Option<Arc<dyn advance_shared_types::turn_attribution::TurnCostAttributionReadPort>> {
        self.progress_lifecycle
            .as_ref()
            .map(|activation| activation.cost_attribution.clone())
    }

    /// Narrow production-composition witness seam: clone only the scheduler's
    /// protected Store boundary; no issuer/verifier/publication authority leaks.
    pub fn protected_turn_boundary_for_test(
        &self,
    ) -> Option<Arc<dyn advance_scheduler::hook::ProtectedTurnExecutionBoundary>> {
        self.progress_lifecycle
            .as_ref()
            .map(|activation| activation.execution_boundary.clone())
    }
}

/// Phase-3 kickoff (2026-06-06): map the additive `RuntimeConfig.run-budget`
/// block (CONTRACT-003) into the run-manager's `RunConfig` budget caps. `pub`
/// so the `system-acceptance` `sys_budget_session_2turn` witness (and the cli
/// `budget_wiring` tests) can build the SAME `RunConfig` the production session
/// run uses. `None` caps → no limit.
pub fn run_config_from(cfg: &RunBudgetConfig) -> RunConfig {
    RunConfig {
        token_limit: cfg.default_token_limit,
        cost_usd_limit: cfg.default_cost_limit_usd,
        rounds_limit: cfg.default_rounds_limit,
        ..RunConfig::default()
    }
}

/// Production wiring entry point.
///
/// Order (BS-1):
/// 1. Snapshot `.agent/config.yaml` ONCE; derive the per-capability
///    active-gate booleans + `needs_key`.
/// 2. **Before** the EventBus exists (so failure leaks nothing): load the real
///    master key into a shared `Arc<SecretStore>` if `secrets`/`llm` is
///    declared; build the cap-fs agent-tree + resolver if `fs` is declared.
/// 3. EventBus production (4 actor tasks + axum HTTP server).
/// 4. cap-grant production (`register_cap_grant`).
/// 5. Register the pre-build providers (secrets / fs / skills / memory /
///    grant / llm) into `builder.host_registry()`, each behind its gate.
/// 6. `builder.build(grant_check)` — constructs the CapabilityInjector +
///    ComponentRuntime with the real `Arc<dyn GrantCheck>`.
/// 7. Register cap-tools into `host.host_registry()` (post-build — the
///    `ToolEngineHandle` only exists after step 6).
/// The production [`MemoryGitRestore`] adapter (rollback-memory, PRD §11.6): reads an agent's
/// memory folder as the latest commit at or before a time held it, over MODULE-003's
/// read-only [`advance_git::DefaultWorkspaceRollback::memory_files_at`] (only the files
/// rollback-memory restores, [`cap_memory::is_rollback_path`]), and commits the
/// files the rollback wrote or removed through the workspace's commit queue, as a turn of
/// the agent. Lives at the composition root so cap-memory keeps zero `advance-git`
/// compile-time edges. Public: the system-acceptance harness wires the SAME adapter over its
/// own workspace repo. Git-side failures reach the caller as a closed set of reason codes;
/// their detail goes to the log only (it carries host paths).
pub struct GitMemoryRestore {
    inner: Arc<advance_git::DefaultWorkspaceRollback>,
    /// The workspace the store keeps the agents' memory folders in.
    workspace: PathBuf,
    /// The queue the restored files are committed through; `None`: they are not committed.
    queue: Option<Arc<dyn GitCommitQueue>>,
    log: LogHandle,
}

impl GitMemoryRestore {
    /// The adapter over `inner`, the repository of `workspace` (where the store keeps the
    /// agents' memory folders), committing through `queue`.
    pub fn new(
        inner: Arc<advance_git::DefaultWorkspaceRollback>,
        workspace: PathBuf,
        queue: Option<Arc<dyn GitCommitQueue>>,
    ) -> Self {
        Self {
            inner,
            workspace,
            queue,
            log: LogHandle::null(),
        }
    }

    /// The same, reporting each git-side failure's detail to `log`.
    pub fn with_log(mut self, log: LogHandle) -> Self {
        self.log = log;
        self
    }
}

/// How long the commit of the restored files may wait for the queue.
const ROLLBACK_MEMORY_COMMIT_TIMEOUT: Duration = Duration::from_secs(30);

/// The reason code a git-side failure reaches the guest as (no host path, no detail).
fn rollback_memory_reason(e: &advance_git::RollbackError) -> &'static str {
    use advance_git::RollbackError as RE;
    match e {
        RE::NotFound { .. } => "git-restore:not-found",
        RE::PermissionDenied { .. } => "git-restore:permission-denied",
        RE::Libgit2 { .. } => "git-restore:libgit2",
        RE::Io(_) => "git-restore:io",
        RE::Checkpoint(_) => "git-restore:invalid-agent-id",
        RE::InvalidTarget { .. } => "git-restore:invalid-target",
    }
}

impl GitMemoryRestore {
    fn strip_workspace_rel(&self, target: &Path) -> Option<String> {
        target
            .strip_prefix(&self.workspace)
            .ok()
            .and_then(|rel| {
                rel.components()
                    .map(|part| match part {
                        std::path::Component::Normal(name) => name.to_str(),
                        _ => None,
                    })
                    .collect::<Option<Vec<&str>>>()
            })
            .filter(|parts| !parts.is_empty())
            .map(|parts| parts.join("/"))
    }
}

#[async_trait::async_trait]
impl MemoryGitRestore for GitMemoryRestore {
    async fn snapshot_at(
        &self,
        folder: &Path,
        timestamp_rfc3339: &str,
    ) -> Result<cap_memory::MemorySnapshot, String> {
        self.snapshot_at_for_agent("", folder, None, timestamp_rfc3339)
            .await
    }

    async fn snapshot_at_for_agent(
        &self,
        _agent_id: &str,
        folder: &Path,
        legacy_folder: Option<&Path>,
        timestamp_rfc3339: &str,
    ) -> Result<cap_memory::MemorySnapshot, String> {
        let Some(rel) = self.strip_workspace_rel(folder) else {
            self.log.err(
                log_keys::ROLLBACK_MEMORY_GIT_FAILED,
                "advance: rollback-memory: the memory folder is outside the workspace",
            );
            return Err("git-restore:permission-denied".to_string());
        };
        let mut candidates = Vec::with_capacity(2);
        if let Some(legacy_rel) = legacy_folder
            .and_then(|leg| self.strip_workspace_rel(leg))
            .filter(|leg| leg != &rel)
        {
            candidates.push(legacy_rel);
        }
        candidates.push(rel.clone());
        match self
            .inner
            .memory_files_at_candidates(
                &candidates,
                timestamp_rfc3339,
                cap_memory::is_rollback_path,
            )
            .await
        {
            Ok(None) => Ok(cap_memory::MemorySnapshot::default()),
            Ok(Some(at)) => Ok(cap_memory::MemorySnapshot {
                commit: Some(at.commit),
                files: at
                    .files
                    .into_iter()
                    .filter_map(|(path, bytes)| {
                        let parts = path
                            .components()
                            .map(|part| match part {
                                std::path::Component::Normal(name) => name.to_str(),
                                _ => None,
                            })
                            .collect::<Option<Vec<&str>>>()?;
                        Some((parts.join("/"), bytes))
                    })
                    .collect(),
            }),
            Err(e) => {
                self.log.err(
                    log_keys::ROLLBACK_MEMORY_GIT_FAILED,
                    format!("advance: rollback-memory could not read {rel} from history: {e:?}"),
                );
                Err(rollback_memory_reason(&e).to_string())
            }
        }
    }

    async fn commit_restored(
        &self,
        agent_id: &str,
        timestamp_rfc3339: &str,
        paths: &[PathBuf],
    ) -> Result<(), String> {
        let Some(queue) = &self.queue else {
            return Ok(());
        };
        if paths.is_empty() {
            return Ok(());
        }
        let bare = agent_id.strip_prefix("agent:").unwrap_or(agent_id);
        let canonical = format!("agent:{bare}");
        // The queue prepends `[turn] [agent:<id>] `: a turn of the agent, as its other writes.
        let req = advance_git::CommitRequest::new(
            canonical.clone(),
            format!("rollback-memory to {timestamp_rfc3339}"),
            paths.to_vec(),
            advance_git::CommitType::Turn,
            canonical,
        );
        let failure =
            match tokio::time::timeout(ROLLBACK_MEMORY_COMMIT_TIMEOUT, queue.submit(req)).await {
                Ok(Ok(Ok(_oid))) => return Ok(()),
                Ok(Ok(Err(e))) => format!("{e:?}"),
                Ok(Err(_canceled)) => "the commit worker closed".to_string(),
                Err(_elapsed) => format!(
                    "the commit timed out after {}s",
                    ROLLBACK_MEMORY_COMMIT_TIMEOUT.as_secs()
                ),
            };
        self.log.err(
            log_keys::ROLLBACK_MEMORY_GIT_FAILED,
            format!("advance: rollback-memory could not commit the restored memory of {bare}: {failure}"),
        );
        Err("git-restore:commit".to_string())
    }
}

/// Wave-17 Lane 3 (MODULE-005-AC-25): materialize the config-declared child-agent
/// hierarchy into `tree` at boot — BEFORE the EventBus exists and BEFORE any message
/// is processed — so a workspace that declares an `agents:` block boots with its root
/// + every declared child already present (each with a workspace territory + identity)
/// rather than only after a runtime `spawn-child`.
///
/// BFS over the declared tree, one batch per parent (the root's children use `root_id`).
/// Each decl's `alias` becomes the spawned child's `AgentId`, so a grandchild names its
/// parent by that alias. The spawner is a template-resolving [`DefaultSpawner`] sharing
/// `tree` (Clone shares the interior `Arc<RwLock<_>>`), so spawned children land in the
/// same store every downstream consumer reads (the cap-fs resolver, the assembler's
/// `# Available Delegates` snapshot, the messaging dispatcher).
///
/// Per decl the MODULE-005 §1.4.5 ensure-present matrix is applied by
/// [`materialize_declared_child`] (2026-09-15: cli-owned so a decl's `capabilities:` reach
/// the spawn — the cap-lifecycle `apply_auto_bootstrap` applier always spawns cap-less):
/// alias present + same territory + same template → skip (idempotent); alias present
/// elsewhere / other template → fail closed; territory occupied by another alias → fail
/// closed; otherwise `spawn_child` with the declared whole-capability ids (subset-gated
/// against the parent by the spawner). Already-materialized territories (a re-boot) are
/// adopted first by [`adopt_existing_declared`]. Fail-closed: any spawn / template / path
/// error aborts boot with [`CliWiringError::ConfigTree`].
///
/// Requires the agent-tree, which is built only when `fs`, `messaging`, or `lifecycle` is
/// declared (the existing tree-construction gate); a config declaring `agents:` without one
/// of them has no tree and materializes nothing.
pub fn materialize_config_tree(
    tree: &Arc<AgentTreeStore>,
    root_id: &AgentId,
    decls: &[crate::agent_config::AgentDecl],
) -> Result<(), CliWiringError> {
    materialize_config_tree_with_resolver(
        tree,
        root_id,
        decls,
        Arc::new(BuiltinTemplateRegistry::new()),
    )
}

/// A declared alias that folds to a reserved id (`user`) still boots; the
/// composition logs [`log_keys::AGENT_ALIAS_RESERVED`] (MODULE-003-AC-30).
pub(crate) fn warn_reserved_agent_aliases(
    log: &LogHandle,
    decls: &[crate::agent_config::AgentDecl],
) {
    for decl in decls {
        if RESERVED_AGENT_IDS
            .iter()
            .any(|reserved| decl.alias.eq_ignore_ascii_case(reserved))
        {
            log.err(
                log_keys::AGENT_ALIAS_RESERVED,
                format!(
                    "advance: WARN reserved agent alias {:?} boots; the `user` namespace is reserved for named versions",
                    decl.alias
                ),
            );
        }
        warn_reserved_agent_aliases(log, &decl.children);
    }
}

/// Pack lane P1: [`materialize_config_tree`] over an explicit
/// [`TemplateResolver`]. `wire_capabilities` passes the composition-root chained
/// resolver (built-ins ∪ pack FQ refs) so a config-declared `template:` may name an
/// installed pack template (`{pack}@{ver}/agent-templates/{name}`); the 3-arg entry
/// keeps the built-in-only behaviour for callers that own no pack registry.
pub fn materialize_config_tree_with_resolver(
    tree: &Arc<AgentTreeStore>,
    root_id: &AgentId,
    decls: &[crate::agent_config::AgentDecl],
    template_resolver: Arc<dyn TemplateResolver>,
) -> Result<(), CliWiringError> {
    materialize_config_tree_with_capabilities(
        tree,
        root_id,
        decls,
        template_resolver,
        &EffectiveCapabilities::default(),
    )
}

/// [`materialize_config_tree_with_resolver`] over an explicit effective set.
pub(crate) fn materialize_config_tree_with_capabilities(
    tree: &Arc<AgentTreeStore>,
    root_id: &AgentId,
    decls: &[crate::agent_config::AgentDecl],
    template_resolver: Arc<dyn TemplateResolver>,
    capabilities: &EffectiveCapabilities,
) -> Result<(), CliWiringError> {
    if decls.is_empty() {
        return Ok(());
    }
    // One template-resolving spawner sharing THIS tree. Mirrors the
    // `register_agent_spawn` block's spawner construction so config-materialized
    // children are indistinguishable from runtime-spawned ones.
    let gate: Arc<dyn SpawnerSubsetGate> = Arc::new(EffectiveSubsetGate::new(capabilities.clone()));
    let spawner = DefaultSpawner::with_template_resolver(
        (**tree).clone(),
        Arc::clone(&gate),
        template_resolver,
    );
    let mut queue: std::collections::VecDeque<(AgentId, &[crate::agent_config::AgentDecl])> =
        std::collections::VecDeque::new();
    queue.push_back((root_id.clone(), decls));
    while let Some((parent_id, children)) = queue.pop_front() {
        // Re-boot leg: a declared child whose territory was already materialized by an earlier
        // daemon lifetime (its target dir carries `.agent/`) is ADOPTED into the tree, because
        // `init_child_workspace` fail-fasts on an existing `.agent/` and would otherwise abort
        // every second boot of a workspace with declared (or client-created) children.
        adopt_existing_declared(tree, &parent_id, children, gate.as_ref())?;
        let parent = tree.get_node(&parent_id).ok_or_else(|| {
            CliWiringError::ConfigTree(format!("declared parent {:?} not in tree", parent_id))
        })?;
        for decl in children {
            materialize_declared_child(tree, &spawner, &parent, decl)?;
        }
        for d in children {
            if !d.children.is_empty() {
                let child_id = tree.node_by_handle(&d.alias).map(|n| n.id).ok_or_else(|| {
                    CliWiringError::ConfigTree(format!("declared agent {} not in tree", d.alias))
                })?;
                queue.push_back((child_id, &d.children));
            }
        }
    }
    Ok(())
}

/// The whole-capability set a declaration carries (`CapParams::empty()` each — the same shape
/// the root node is seeded with and a client create requests).
fn declared_capabilities(decl: &crate::agent_config::AgentDecl) -> Vec<Capability> {
    decl.capabilities
        .iter()
        .map(|c| Capability {
            id: advance_shared_types::capability::CapabilityId::new(c.as_str()),
            params: CapParams::empty(),
        })
        .collect()
}

/// One decl through the MODULE-005 §1.4.5 ensure-present matrix, spawning with the declared
/// capabilities (see [`materialize_config_tree`]).
fn materialize_declared_child(
    tree: &Arc<AgentTreeStore>,
    spawner: &dyn Spawner,
    parent: &AgentNode,
    decl: &crate::agent_config::AgentDecl,
) -> Result<(), CliWiringError> {
    let err = |m: String| CliWiringError::ConfigTree(format!("declared agent {}: {m}", decl.alias));
    let expected = cap_lifecycle::workspace::resolve_under_parent(
        &parent.workspace_path,
        &decl.target_path,
        tree.workspace_root(),
    )
    .map_err(|e| err(format!("invalid target-path: {e}")))?;
    if let Some(existing) = tree.node_by_handle(&decl.alias) {
        if existing.workspace_path == expected
            && existing.template_ref.as_deref() == Some(decl.template.as_str())
        {
            return Ok(()); // adopted / already materialized — idempotent
        }
        return Err(err(format!(
            "conflicts with an existing tree node (territory {}, template {:?})",
            existing.workspace_path.display(),
            existing.template_ref
        )));
    }
    if let Some(occupant) = tree
        .snapshot()
        .nodes
        .iter()
        .find(|n| n.workspace_path == expected)
    {
        return Err(err(format!(
            "target-path {} is occupied by agent {:?}",
            expected.display(),
            occupant.id
        )));
    }
    // The declared alias is the child's HANDLE; the immutable id is whatever the child's own
    // document already carries (a territory materialized by an earlier lifetime whose `.agent/`
    // marker is gone), else freshly minted (the spawner persists it).
    let child_id = cap_lifecycle::identity::read_agent_id(&expected)
        .unwrap_or_else(cap_lifecycle::identity::new_agent_id);
    spawner
        .spawn_child(SpawnChildConfig {
            handle: Some(decl.alias.clone()),
            parent_id: parent.id.clone(),
            child_id: AgentId(child_id),
            child_workspace_path: decl.target_path.clone(),
            capabilities: declared_capabilities(decl),
            template_ref: Some(decl.template.clone()),
            binary: None,
        })
        .map(|_| ())
        .map_err(|e| err(format!("spawn failed: {e}")))
}

/// Adopt already-materialized declared territories into `tree` (the re-boot half of
/// `materialize_config_tree`). For each decl under `parent_id` whose alias is absent from the
/// tree but whose resolved target dir already carries a real `.agent/` directory, insert the
/// Child node WITHOUT re-materializing (the skeleton, template files, memory, and driver from
/// the earlier lifetime stay byte-identical). A fresh target (no `.agent/`) is left to
/// `apply_auto_bootstrap`, which spawns it; an adopted alias is then seen by the applier as
/// "alias present, path matches, same template → skip". Path rules are the applier's own
/// (`resolve_under_parent` + `symlink_check`), so adoption can never widen what a decl may
/// name. Adopted nodes carry the decl's `capabilities:` (subset-gated against the parent node
/// with the same gate the spawner uses), so a client-created child keeps the
/// capability set it was created/updated with across daemon restarts.
fn adopt_existing_declared(
    tree: &Arc<AgentTreeStore>,
    parent_id: &AgentId,
    decls: &[crate::agent_config::AgentDecl],
    gate: &dyn SpawnerSubsetGate,
) -> Result<(), CliWiringError> {
    let Some(parent) = tree.get_node(parent_id) else {
        return Ok(()); // the applier reports ParentNotFound
    };
    for decl in decls {
        if tree.node_by_handle(&decl.alias).is_some() {
            continue;
        }
        let Ok(target) = cap_lifecycle::workspace::resolve_under_parent(
            &parent.workspace_path,
            &decl.target_path,
            tree.workspace_root(),
        ) else {
            continue; // the applier reports InvalidTargetPath
        };
        let marker = target.join(".agent");
        let is_materialized = std::fs::symlink_metadata(&marker)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false);
        if !is_materialized {
            continue;
        }
        cap_lifecycle::workspace::symlink_check(tree.workspace_root(), &target).map_err(|e| {
            CliWiringError::ConfigTree(format!("adopt declared agent {}: {e}", decl.alias))
        })?;
        let capabilities = declared_capabilities(decl);
        gate.check(&parent.capabilities, &capabilities)
            .map_err(|e| {
                CliWiringError::ConfigTree(format!("adopt declared agent {}: {e}", decl.alias))
            })?;
        // Adopt under the id the territory persisted (so grants, memory and ledger rows written
        // in the earlier lifetime stay attached); mint + persist one for a pre-`id` territory.
        let id = cap_lifecycle::identity::ensure_agent_id(&target).map_err(|e| {
            CliWiringError::ConfigTree(format!("adopt declared agent {}: {e}", decl.alias))
        })?;
        tree.insert_child_with_handle(
            parent_id,
            AgentNode {
                id: AgentId(id),
                kind: AgentKind::Child,
                parent: Some(parent_id.clone()),
                workspace_path: target,
                capabilities,
                template_ref: Some(decl.template.clone()),
                status: AgentStatus::Active,
            },
            Some(decl.alias.clone()),
        )
        .map_err(|e| {
            CliWiringError::ConfigTree(format!("adopt declared agent {}: {e}", decl.alias))
        })?;
    }
    Ok(())
}

/// How [`wire_capabilities_inner`] composes: the existing test seams, the composition's
/// options, and where the wiring and the objects it builds report.
pub(crate) struct WiringOptions {
    /// Deterministic DNS and the external HTTP peer inside the channel security chain
    /// (test seam).
    pub channel_security_override: Option<crate::channels_boot::ChannelSecurityTestOverride>,
    /// The canonical HOME the progress-lifecycle anchor is kept under, instead of the
    /// process `HOME` (test seam).
    pub home_override: Option<PathBuf>,
    /// The canonical root of the platform state kept outside the home (the
    /// progress-lifecycle anchor, the CONTRACT-218 platform directory). It wins over
    /// `home_override`, which wins over the process `HOME`.
    pub state_root: Option<PathBuf>,
    /// A master key the host holds: used as given whenever a key is needed (never
    /// loaded, migrated, minted or persisted).
    pub master_key: Option<Zeroizing<[u8; 32]>>,
    /// Whether the EventBus runs its HTTP / WebSocket server.
    pub event_bus_ws: bool,
    /// Whether and how the Client API is bound.
    pub client_api: ClientApiOptions,
    /// Where the wiring's diagnostics go.
    pub log: LogHandle,
    /// Records the objects and listeners the wiring builds (test-only).
    #[cfg(feature = "test-support")]
    pub probe: Option<Arc<crate::test_support::ComposeProbe>>,
    /// The wiring fails right after the git commit queue started (test-only).
    #[cfg(feature = "test-support")]
    pub fail_after_git_queue: bool,
    /// Deterministic DNS and the external HTTP peer inside the LLM egress chain
    /// (test seam).
    #[cfg(feature = "test-support")]
    pub llm_security_override: Option<crate::test_support::LlmSecurityOverride>,
    /// Prepared extensions for this composition (`empty()` when none).
    pub extensions: Arc<ExtensionSet>,
    /// Whether OSS code of this composition may start child processes.
    pub processes: ProcessPolicy,
    /// Whether the runtime config and installed packs are watched and applied live.
    pub hot_reload: bool,
    /// Whether the ChatGPT sign-in object (and its callback listener) is built.
    pub oauth_callback: bool,
}

impl WiringOptions {
    /// What [`wire_capabilities`] does: no test seam, today's platform-state locations and
    /// master key, the EventBus server and the daemon's Client API, diagnostics discarded.
    pub(crate) fn compat() -> Self {
        Self {
            channel_security_override: None,
            home_override: None,
            state_root: None,
            master_key: None,
            event_bus_ws: true,
            client_api: ClientApiOptions::daemon(),
            log: LogHandle::null(),
            #[cfg(feature = "test-support")]
            probe: None,
            #[cfg(feature = "test-support")]
            fail_after_git_queue: false,
            #[cfg(feature = "test-support")]
            llm_security_override: None,
            extensions: ExtensionSet::empty(),
            processes: ProcessPolicy::Allow,
            hot_reload: true,
            oauth_callback: true,
        }
    }
}

/// Every stoppable item the wiring starts, recorded as each one is created (an
/// `Arc` clone or the moved task handle). A failure part-way through the wiring
/// returns it ([`WiringFailure`]), so what was started is stopped exactly as on
/// the success path, where the composition takes the same items out of
/// [`WiringHandles`].
#[derive(Default)]
pub(crate) struct HoldStoppers {
    pub event_bus: Option<Arc<EventBus>>,
    /// The cap-grant TTL sweeper task and its strong `Arc` (the task holds a `Weak`).
    pub cap_grant_sweeper_handle: Option<tokio::task::JoinHandle<()>>,
    pub cap_grant_sweeper_arc: Option<Arc<cap_grant::TtlSweeper>>,
    pub perchild_manager: Option<Arc<PerChildLoopManager>>,
    pub git_queue: Option<Arc<DefaultGitCommitQueue>>,
    /// Operator files core whose retry pump is aborted inside `holds.git_queue`.
    pub files_retry: Option<Arc<OperatorFiles>>,
    pub chatgpt_sign_in: Option<Arc<advance_home::ChatGptSignIn>>,
    pub packs_watcher: Option<tokio::task::JoinHandle<()>>,
    pub breaker_subscriber: Option<advance_messaging::BreakerSubscriber>,
    pub llm_stream_reaper: Option<Arc<cap_llm::AgentStreamReaper>>,
    pub adapter_workers: Vec<Arc<dyn crate::client_api_adapters::WorkerControl>>,
    pub extension_secret_store: Option<Arc<SecretStore>>,
    pub extension_holds: Vec<crate::inference::ExtensionHold>,
    /// Claimed-entry preflight tasks. Reaches teardown on both the wiring-failure
    /// path (`started` is the returned `partial`) and the success path
    /// (`WiringHandles` takes it and `Composition::from_graph` moves it onto
    /// these stoppers).
    pub claimed_preflight: Option<crate::inference::ClaimedPreflightStopper>,
    /// The MCP client, shut down with the loops so stdio process groups do not outlive them.
    pub mcp: Option<Arc<crate::mcp_wiring::McpRuntime>>,
    /// The home's L6 runs, cancelled with the loops that start them.
    pub l6_runs: Option<Arc<crate::l6_wiring::L6Runs>>,
    /// The orthogonal executions reconciler, shut down with the loops before EventBus teardown.
    pub execution_reconciler:
        Option<Arc<advance_scheduler::execution_reconciler::ExecutionReconciler>>,
}

/// An error inside wiring: either an existing CLI wiring failure or a
/// composition error from an extension callback.
pub(crate) enum WiringError {
    Cli(CliWiringError),
    Compose(ComposeError),
}

impl From<CliWiringError> for WiringError {
    fn from(error: CliWiringError) -> Self {
        Self::Cli(error)
    }
}

/// A wiring failure, with everything the wiring had started by then.
pub(crate) struct WiringFailure {
    pub error: WiringError,
    pub partial: HoldStoppers,
}

/// A failure before the wiring started anything that needs stopping (the steps
/// before the EventBus: their objects are released when they drop).
impl From<CliWiringError> for WiringFailure {
    fn from(error: CliWiringError) -> Self {
        Self {
            error: error.into(),
            partial: HoldStoppers::default(),
        }
    }
}

/// Whether `workspace` is an initialized advance home — the only kind of directory the
/// wiring bootstraps a git repository in (step 1b). `advance init` writes both
/// `.advance/runtime-config.yaml` and `.agent/config.yaml`; either marker (a real
/// directory, never a symlink) qualifies, so a test home that carries only the agent
/// config is bootstrapped too, while an arbitrary directory is only probed.
fn is_initialized_workspace(workspace: &Path) -> bool {
    [".advance", ".agent"].iter().any(|marker| {
        std::fs::symlink_metadata(workspace.join(marker))
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
    })
}

/// Wire the production capability graph. Its diagnostics are not reported. On a
/// failure, whatever the wiring had started is stopped before the error returns.
pub async fn wire_capabilities(
    builder: RuntimeHostBuilder,
    workspace: &Path,
) -> Result<(RuntimeHost, WiringHandles), CliWiringError> {
    wire_and_stop_on_failure(builder, workspace, WiringOptions::compat()).await
}

/// Test seam: inject a canonical HOME so progress-lifecycle bootstrap does not
/// share the process HOME (which races under `cargo test` parallelism and can
/// trip `progress-lifecycle-path-policy-rejected` on runner temp layouts).
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub async fn wire_capabilities_with_home_for_test(
    builder: RuntimeHostBuilder,
    workspace: &Path,
    home: &Path,
) -> Result<(RuntimeHost, WiringHandles), CliWiringError> {
    let opts = WiringOptions {
        home_override: Some(home.to_path_buf()),
        ..WiringOptions::compat()
    };
    wire_and_stop_on_failure(builder, workspace, opts).await
}

/// Production-composition witness entry point.  It preserves the complete
/// `wire_capabilities` graph and substitutes only deterministic DNS plus the
/// external HTTP peer inside the channel security chain.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub async fn wire_capabilities_with_channel_security_for_test(
    builder: RuntimeHostBuilder,
    workspace: &Path,
    ssrf: Arc<dyn SsrfGuard>,
    executor: Arc<dyn HttpExecutor>,
) -> Result<(RuntimeHost, WiringHandles), CliWiringError> {
    let opts = WiringOptions {
        channel_security_override: Some(crate::channels_boot::ChannelSecurityTestOverride::new(
            ssrf, executor,
        )),
        ..WiringOptions::compat()
    };
    wire_and_stop_on_failure(builder, workspace, opts).await
}

/// The public entry points' shape: on a failure, stop what the wiring started
/// (`HoldStoppers::teardown_standalone`), then return the error.
async fn wire_and_stop_on_failure(
    builder: RuntimeHostBuilder,
    workspace: &Path,
    opts: WiringOptions,
) -> Result<(RuntimeHost, WiringHandles), CliWiringError> {
    match wire_capabilities_inner(builder, workspace, opts).await {
        Ok(pair) => Ok(pair),
        Err(WiringFailure { error, partial }) => {
            partial.teardown_standalone(&LogHandle::null()).await;
            Err(match error {
                WiringError::Cli(error) => error,
                WiringError::Compose(error) => CliWiringError::ConfigTree(error.to_string()),
            })
        }
    }
}

pub(crate) async fn wire_capabilities_inner(
    builder: RuntimeHostBuilder,
    workspace: &Path,
    opts: WiringOptions,
) -> Result<(RuntimeHost, WiringHandles), WiringFailure> {
    let WiringOptions {
        channel_security_override,
        home_override,
        state_root,
        master_key: provided_master_key,
        event_bus_ws,
        client_api: client_api_options,
        log,
        #[cfg(feature = "test-support")]
        probe,
        #[cfg(feature = "test-support")]
        fail_after_git_queue,
        #[cfg(feature = "test-support")]
        llm_security_override,
        extensions,
        processes,
        hot_reload,
        oauth_callback,
    } = opts;
    let effective = extensions.effective_capabilities().clone();
    probe_record!(probe, |record| {
        record.effective_capabilities = Some(effective.clone());
    });
    let home_override = home_override.as_deref();
    let state_root = state_root.as_deref();
    // Step 1 — snapshot the agent config YAML ONCE.
    //
    // Audit-R1 (Slice AG) TOCTOU note: the snapshot lets the L0-active checks
    // here observe the SAME bytes. cap-grant's `register_cap_grant` still does
    // its OWN read via `compile_from_path`; that residual window is documented
    // in the Slice-AG history and is bounded by workspace 0o700 perms.
    // Root identity (id/handle) — resolved and persisted BEFORE the config snapshot so the
    // bytes read below already carry the `id` / `handle` keys this boot runs under.
    let root = crate::agent_config::resolve_root_identity(workspace)
        .map_err(CliWiringError::ConfigTree)?;
    let root_uid: String = root.id.clone();
    let root_colon: String = root.mailbox_id();
    let agent_config = workspace.join(".agent/config.yaml");
    // Read the agent config YAML ONCE via the shared helper (bounded 1 MiB read;
    // `None` on absent/oversize/unreadable → graceful degradation). The snapshot
    // lets the L0-active checks here observe the SAME bytes the agent-loop's
    // `agent_config::active_capabilities` uses (WS-A), so L0 registration and
    // guest-linker CapRequest injection cannot drift. (cap-grant's
    // `register_cap_grant` still does its OWN read via `compile_from_path`; that
    // residual window is documented in the Slice-AG history and bounded by the
    // workspace 0o700 perms.)
    let agent_yaml: Option<Vec<u8>> = crate::agent_config::read_agent_yaml(workspace);

    // Step 1b (git-family PR-1) — the workspace git repository (MODULE-003).
    // An initialized workspace (an `advance init` home: `.advance/` or `.agent/`)
    // without `.git` is bootstrapped HERE, before anything below opens the repo
    // (the auto-loop driver in 4b, the commit queue in 5b, the rollback-memory git
    // half, the L6 committer): single-branch `main`, `.gitignore` installed,
    // idempotent — so a fresh home gets history from its first turn instead of
    // the silent "not a repo → no commits, no events" degrade. An EXISTING
    // repository is never rewritten: a HEAD off `main` (or a second local branch)
    // is reported and exposed (`WiringHandles::git_repo_status` →
    // `/client/git/status`, `/client/health`), and the commit queue's own
    // single-branch guard keeps refusing commits until an operator restores it.
    // A directory that is not an initialized workspace is only probed.
    //
    // `GcTask` (`advance_git::GcTask`) is spawned once wiring completes whenever
    // `git_queue_owner` is present, persisting `pack-<sha>.pack` + `.idx` into
    // `.git/objects/pack/` when loose objects accumulate.
    let git_repo_status = if is_initialized_workspace(workspace) {
        advance_git::ensure_workspace_repo(workspace)
    } else {
        advance_git::repo_status(workspace)
    };
    match &git_repo_status {
        GitRepoStatus::NotMain { observed } => log.err(
            log_keys::GIT_REPO_NOT_MAIN,
            format!(
                "advance: workspace git repository is not on the single main branch (observed {observed}); commits stay disabled until HEAD is refs/heads/main and no other local branch exists"
            ),
        ),
        GitRepoStatus::Unreadable { reason } => log.err(
            log_keys::GIT_REPO_UNREADABLE,
            format!("advance: workspace git repository is unreadable: {reason}"),
        ),
        GitRepoStatus::Ready | GitRepoStatus::Missing => {}
    }
    probe_record!(probe, |record| record.git_repo_status =
        Some(git_repo_status.clone()));

    // Per-capability active gate. `None` yaml (no `.agent/config.yaml`) → every
    // capability inactive → graceful degradation (preserves Slice-AG T-AG-04).
    let yaml = agent_yaml.as_deref();
    let declares = |cap: &str| {
        yaml.map(|y| crate::agent_config::yaml_declares_active_capability(y, cap))
            .unwrap_or(false)
    };
    let declares_secrets = declares("secrets");
    let declares_fs = declares("fs");
    let declares_skills = declares("skills");
    let declares_memory = declares("memory");
    let declares_grant = declares("grant");
    let declares_llm = declares("llm");
    let declares_tools = declares("tools");
    let declares_web = declares("web");
    let web_cfg_snapshot = builder.config().web.clone();
    // The operator's MCP server files, read once and only for a root that declares
    // `mcp` (bad files are skipped, never fatal). A server that needs secrets opens
    // the secret store, as `secrets` / `llm` do; without one, `mcp` needs no key.
    let mcp_plane = crate::mcp_wiring::McpControlPlane::new(workspace, &builder.config().mcp)
        .with_log(log.clone());
    let mcp_sink = Arc::new(crate::mcp_wiring::ControlPlaneMcpSink::new(
        mcp_plane.clone(),
    ));
    let mcp_servers = declares("mcp").then(|| mcp_plane.scan());
    let mcp_needs_secrets = mcp_servers
        .as_ref()
        .is_some_and(|servers| servers.need_secrets());
    // What OSS opens the secret store for; an extension that needs one reuses it
    // (`SecretPlan::ReuseOss`) or, without it, gets its own (`BuildForExtensions`).
    let opens_secret_store = declares_secrets || declares_llm || mcp_needs_secrets;
    let secret_plan = match extensions.secret_plan(opens_secret_store) {
        Ok(plan) => plan,
        Err(error) => {
            return Err(WiringFailure {
                error: WiringError::Compose(error),
                partial: HoldStoppers::default(),
            });
        }
    };
    // Pack lane P1: ONE pack registry rescanned from
    // `<workspace>/<pack.packs-dir>` (created when absent — a fresh `advance init`
    // workspace boots with an empty registry), the chained template resolver
    // (built-ins ∪ pack FQ refs) every spawner below shares, and the evaluator
    // resolver the auto-loop driver gets. Built BEFORE the EventBus so a rescan
    // failure (fail-closed) leaks no actor tasks.
    let pack_wiring: PackWiring =
        build_pack_wiring(&workspace.join(&builder.config().pack.packs_dir), None)
            .await
            .map_err(CliWiringError::Pack)?;
    let template_resolver: Arc<dyn TemplateResolver> = pack_wiring.template_resolver.clone();
    // Installed packs → the running runtime: meta-schema extensions (merged in memory into the
    // live schema), presets and skill tools. The parts attach below as they are built; applied
    // at boot and again on every install / uninstall (Client API, or the packs-dir watcher for
    // installs made by another process).
    let pack_runtime = Arc::new(
        crate::pack_runtime::PackRuntime::new(
            pack_wiring.registry.clone(),
            pack_wiring.packs_dir.clone(),
        )
        .with_log(log.clone()),
    );
    let evidence_ids = Arc::new(EvidenceIdStore::new());
    // await-leg B-2 (2026-06-22): gate the production messaging chain (await-replies
    // + heartbeat host-fns + the suspend sink). await-leg B-4a (2026-06-22) flipped
    // `"messaging"` INTO `agent_config::KNOWN_CAPABILITIES`, so a `messaging`-declaring
    // agent now ALSO gets a `messaging` CapRequest injected (`start.rs` `caps =
    // active_capabilities(..)`) → the guest LINKS the interface and its `await-replies`
    // parks the Run via the suspend sink. DORMANT only for shipped agents (none declare
    // messaging). This `declares` gate (L0 registration) and `active_capabilities` (the
    // guest CapRequest) read the SAME config, so registration ↔ link stay symmetric.
    let declares_messaging = declares("messaging");
    // Wave-23 `perchild-daemon-1` seam (a): a `lifecycle`-declaring guest links
    // `spawn-child`; the agent tree + spawn host-fns must exist for it, and the
    // per-child daemon observer serves the spawned children.
    let declares_lifecycle = declares("lifecycle");
    // CONTRACT-215/216 uses the existing operator master-key path to derive its
    // journal-only integrity subkey. Messaging therefore needs the key even
    // when neither secrets nor llm is guest-visible.
    let needs_key = declares_secrets
        || declares_llm
        || declares_messaging
        || declares_lifecycle
        || mcp_needs_secrets
        || secret_plan == SecretPlan::BuildForExtensions;

    // Step 2a — load the real master key and stage the complete C216→C215
    // journal/factory graph before EventBus, host registration, listeners, or
    // any other externally reachable runtime object exists. A key the host provided is
    // used as given (no migration, no load, no mint); a home that needs no key stays
    // keyless either way. The provider admin keeps its own copy of a provided key
    // (below).
    let provided_key_for_admin = provided_master_key.clone();
    let mut master_key = if !needs_key {
        None
    } else if let Some(provided) = provided_master_key {
        probe_record!(probe, |record| record.master_key_from_config = Some(false));
        Some(provided)
    } else {
        probe_record!(probe, |record| record.master_key_from_config = Some(true));
        // keychain-sync: a home whose config moved
        // to keychain-sync while it still carries `master.key` + `secrets.json` is migrated
        // HERE, before the key is loaded, so the daemon boots on the keychain items (each
        // name is round-trip verified; the files are renamed `*.migrated`). Idempotent — a
        // File-mode home or an already-migrated home is untouched.
        match cap_secrets::auto_migrate_if_needed(
            workspace,
            &builder.config().secrets,
            &DefaultEntryProvider,
            None,
        ) {
            Ok(Some(report)) => log.err(
                log_keys::KEYCHAIN_MIGRATED,
                format!(
                    "advance: migrated {} secret(s) into the synchronized keychain ({} file(s) renamed)",
                    report.migrated.len(),
                    report.renamed.len()
                ),
            ),
            Ok(None) => {}
            Err(e) => return Err(CliWiringError::MasterKey(e).into()),
        }
        Some(load_real_master_key(workspace, &builder.config().secrets)?)
    };
    let progress_lifecycle_staging: Option<ProgressLifecycleBootstrapStaging> =
        if declares_messaging {
            let key = master_key
                .as_ref()
                .expect("declares_messaging is included in needs_key");
            Some(
                match (state_root, home_override) {
                    (Some(root), _) => {
                        crate::progress_lifecycle_bootstrap::bootstrap_progress_lifecycle_at(
                            &*key,
                            workspace,
                            crate::progress_lifecycle_bootstrap::AnchorBase::StateRoot(root),
                            None,
                        )
                    }
                    (None, Some(home)) => {
                        crate::progress_lifecycle_bootstrap::bootstrap_progress_lifecycle_with_home(
                            &*key,
                            workspace,
                            Some(home),
                            None,
                        )
                    }
                    (None, None) => bootstrap_progress_lifecycle(&*key, workspace),
                }
                .map_err(|error| CliWiringError::ProgressLifecycle(error.code()))?,
            )
        } else {
            None
        };

    // cap-secrets/cap-llm consume the original operator key after the journal
    // has derived its purpose-separated subkey. A messaging-only boot does not
    // open the secret-value storage backend.
    let secret_store: Option<Arc<SecretStore>> = if opens_secret_store {
        let key = master_key
            .take()
            .expect("what opens the secret store is included in needs_key");
        // WS-A: persistent backend so the daemon resolves provider keys (provisioned via
        // `advance secrets set` / the providers family) at request time. Was
        // `InMemorySecretStorage`, which started EMPTY every boot, so a provider
        // `api-key-secret` reference never resolved. The factory picks the layout the
        // `secrets:` block selects: `<ws>/.advance/secrets.json` (File sources) or the
        // synchronized keychain items (`keychain-sync`).
        let storage: Arc<dyn SecretStorage> =
            cap_secrets::open_storage(workspace, &builder.config().secrets, None, Some(&*key))
                .map_err(CliWiringError::SecretStorage)?;
        Some(Arc::new(SecretStore::new(key, storage)))
    } else {
        None
    };
    let extension_secret_store: Option<Arc<SecretStore>> = match secret_plan {
        SecretPlan::ReuseOss => secret_store.clone(),
        SecretPlan::BuildForExtensions => {
            let key = master_key
                .take()
                .expect("BuildForExtensions is included in needs_key");
            let storage: Arc<dyn SecretStorage> =
                cap_secrets::open_storage(workspace, &builder.config().secrets, None, Some(&*key))
                    .map_err(CliWiringError::SecretStorage)?;
            Some(Arc::new(SecretStore::new(key, storage)))
        }
        SecretPlan::NotNeeded => None,
    };
    drop(master_key.take());
    // A provided key also backs the provider admin's key store when no live store exists,
    // so the admin never falls back to opening (and possibly minting) a key of its own.
    // The capabilities' view is unchanged: `secret_store` stays as declared.
    let provided_key_admin_store: Option<Arc<SecretStore>> = match provided_key_for_admin {
        Some(key) if secret_store.is_none() => {
            let storage: Arc<dyn SecretStorage> =
                cap_secrets::open_storage(workspace, &builder.config().secrets, None, Some(&*key))
                    .map_err(CliWiringError::SecretStorage)?;
            Some(Arc::new(SecretStore::new(key, storage)))
        }
        _ => None,
    };
    // Pack lane P2: the pack materializer resolves workflow /
    // mcp `secret-refs` through the SAME cap-secrets store (P1 left the slot
    // unwired, so every ref was `MissingSecret`). No store (nothing above opened
    // one) → the slot stays unbound and keeps failing closed.
    if let Some(store) = secret_store.as_ref() {
        let _ = pack_wiring.secret_store.bind(Arc::new(
            crate::pack_production::CapSecretsSecretStore::new(Arc::clone(store)),
        ));
    }

    // Step 2b — cap-fs agent-tree + resolver + schema (before EventBus → the
    // fallible `AgentTreeStore::new`/`insert_root` leak nothing on failure).
    // A single `root` root lets the resolver resolve the default
    // agent's territory. 011 (Wave-11 Lane B): the cap-lifecycle spawn host-fns
    // now SHARE this tree (the 5-spawn `register_agent_spawn` block below), so fs
    // resolves real spawned-agent territories as the tree grows.
    // Stage-C SAT-A: build the `AgentTreeStore` as an `Arc` FIRST, then clone it
    // into BOTH the cap-fs resolver AND `agent_tree_snapshot` (exposed via
    // `WiringHandles` for the context-assembler's `# Available Delegates`
    // section). `AgentTreeStore` impls `AgentTreeSnapshot` and uses interior
    // mutability (so `insert_root` takes `&self`).
    // await-leg B-2 (2026-06-22): hoist the single `root`-root
    // `AgentTreeStore` so it is built when EITHER cap-fs OR messaging is declared —
    // the messaging dispatcher (`MailboxDispatcherImpl`) needs an `AgentTreeReader`,
    // and reusing ONE tree keeps the agent hierarchy single-sourced. PRE-EventBus,
    // so a failure leaks nothing (same discipline as the cap-fs block below, whose
    // tree-construction this replaces). The cap-fs resolver + `agent_tree_snapshot`
    // stay gated on `declares_fs`; a messaging-only (no-fs) agent gets the tree (for
    // the dispatcher) but NO resolver/snapshot — `# Available Delegates` behavior
    // unchanged for fs agents, absent for non-fs agents exactly as before.
    let agent_tree: Option<Arc<AgentTreeStore>> =
        if declares_fs || declares_messaging || declares_lifecycle {
            let tree = Arc::new(
                AgentTreeStore::new(workspace.to_path_buf()).map_err(CliWiringError::AgentTree)?,
            );
            // Wave-23 seam (a): seed the root node's capabilities from the root's
            // ACTIVE declared caps (whole-capability, `CapParams::empty()`), so the
            // spawn subset gate (`spawn_child` checks child caps ⊆ parent node caps)
            // admits a child requesting any cap the root holds — e.g. a `messaging`
            // child. Was `Vec::new()`, which rejected every non-empty child request.
            let root_caps: Vec<Capability> =
                crate::agent_config::active_capabilities_with(yaml, &effective)
                    .into_iter()
                    .map(|r| Capability {
                        id: r.capability,
                        params: CapParams::empty(),
                    })
                    .collect();
            tree.insert_root_with_handle(
                AgentNode {
                    id: AgentId(root_uid.clone()),
                    kind: AgentKind::Root,
                    parent: None,
                    workspace_path: workspace.to_path_buf(),
                    capabilities: root_caps,
                    template_ref: None,
                    status: AgentStatus::Active,
                },
                Some(root.handle.clone()),
            )
            .map_err(CliWiringError::AgentTree)?;
            Some(tree)
        } else {
            None
        };

    // Wave-17 Lane 3 (M005-AC-25): materialize config-declared child agents into the
    // freshly-rooted tree — BEFORE the EventBus / any message. `parse_agents_config`
    // reuses the `yaml` snapshot read above (no second disk read, no TOCTOU window).
    // No `agents:` block ⇒ empty ⇒ no-op (root-only boot byte-identical). Fail-closed
    // on a malformed / over-budget declared hierarchy. Gated on the tree existing
    // (`declares_fs || declares_messaging`): a config without fs/messaging has no tree
    // and so declares no materializable territory.
    if let Some(tree) = agent_tree.as_ref() {
        let decls = crate::agent_config::parse_agents_config_with(yaml, &effective)
            .map_err(|e| CliWiringError::ConfigTree(format!("{e}")))?;
        warn_reserved_agent_aliases(&log, &decls);
        materialize_config_tree_with_capabilities(
            tree,
            &AgentId(root_uid.clone()),
            &decls,
            template_resolver.clone(),
            &effective,
        )?;
    }

    let mut agent_tree_snapshot: Option<Arc<dyn AgentTreeSnapshot>> = None;
    let fs_handles: Option<(Arc<dyn VirtualPathResolver>, Arc<MetaSchemaLoader>)> = if declares_fs {
        let tree = agent_tree
            .clone()
            .expect("declares_fs ⇒ agent_tree built (declares_fs || declares_messaging)");
        let snapshot: Arc<dyn AgentTreeSnapshot> = tree.clone();
        agent_tree_snapshot = Some(snapshot);
        let resolver: Arc<dyn VirtualPathResolver> = Arc::new(DefaultVirtualPathResolver::new(
            workspace.to_path_buf(),
            tree,
        ));
        let schema = Arc::new(MetaSchemaLoader::new_with_default(
            workspace.join(".agent/meta-schema.yaml"),
        ));
        // The workspace file (when present) is the merge base; installed packs' extensions
        // merge on top at the first `pack_runtime.apply()` below.
        pack_runtime.attach_schema(
            Arc::clone(&schema),
            workspace.join(".agent/meta-schema.yaml"),
        );
        probe_record!(probe, |record| record.pack_schema_attached = Some(true));
        Some((resolver, schema))
    } else {
        None
    };

    // Step 2c (Backbone Step 3) — open the PERSISTENT cap-memory store rooted at
    // `<ws>/.agent/memory` (before the EventBus exists → a PersistError leaks no
    // bus tasks, same fail-closed discipline as step 2a/2b). `KnowledgeJsonlStore`
    // (inside `open`) `create_dir_all`s the root (umask-honoring) and re-asserts
    // each per-agent subdir to 0700 (the `.agent` parent + workspace already enforce
    // 0o700 per the Slice-AG trust boundary, and per-agent jsonl files are 0600), so
    // the dir is created safely and coexists with cap-skills' `<ws>/.agent` (distinct
    // subpath). The
    // opened store is registered into the host registry in step 5d below; it is
    // the SAME store the WIT remember/recall/forget/recall-at handlers read+write,
    // so production memory now persists across restarts (MODULE-011-AC-39).
    let mut known_memory_agents: Vec<(String, PathBuf)> = Vec::new();
    let mut memory_migration = cap_memory::MigrationReport::default();
    let (memory_store, memory_root, l6_home): (
        Option<Arc<MemoryStore>>,
        Option<PathBuf>,
        Option<crate::l6_wiring::L6Home>,
    ) = if declares_memory {
        known_memory_agents.push((root_uid.clone(), workspace.to_path_buf()));
        if root.handle != root_uid {
            known_memory_agents.push((root.handle.clone(), workspace.to_path_buf()));
        }
        if root_uid != "root" && root.handle != "root" {
            known_memory_agents.push(("root".to_string(), workspace.to_path_buf()));
        }
        if let Some(tree) = agent_tree.as_ref() {
            for node in tree.snapshot().nodes {
                if node.id.0 != root_uid {
                    known_memory_agents.push((node.id.0, node.workspace_path));
                }
            }
        }
        memory_migration = cap_memory::adopt_legacy_memory_folders(workspace, &known_memory_agents);
        let default_mem_root = workspace.join(".agent/memory");
        let layout = cap_memory::MemoryLayout::workspace_rooted(default_mem_root.clone());
        for (id, agent_ws) in &known_memory_agents {
            layout.register_agent_folder(id, agent_ws.join(".agent/memory"));
        }
        for (deferred_id, legacy_dir) in &memory_migration.deferred_legacy_folders {
            layout.register_agent_folder(deferred_id, legacy_dir.clone());
        }
        let layout = Arc::new(layout);
        let store = Arc::new(
            MemoryStore::open_with_layout(Arc::clone(&layout), DEFAULT_MAX_ACTIVE_PER_AGENT)
                .map_err(CliWiringError::MemoryStore)?,
        );
        let home = crate::l6_wiring::L6Home::with_layout(layout);
        (Some(store), Some(default_mem_root), Some(home))
    } else {
        (None, None, None)
    };

    // CONTRACT-217/218 production composition opens and bootstraps the durable
    // registry (including authenticated v1 -> v2 schema upgrade when opening an
    // existing home) before seeding the EventBus sensitive-parameter source.
    let component_registry = if declares_lifecycle {
        Some(
            crate::sensitive_params::open_component_registry(workspace)
                .await
                .map_err(CliWiringError::ConfigTree)?,
        )
    } else {
        None
    };
    let contract218_runtime = match component_registry.as_ref() {
        Some(registry) => Some(
            crate::contract218_bootstrap::bootstrap_contract218_at(
                workspace,
                Arc::clone(registry),
                state_root,
            )
            .await
            .map_err(CliWiringError::ConfigTree)?,
        ),
        None => None,
    };
    let sensitive_params_source = match component_registry.as_ref() {
        Some(registry) => Arc::new(
            crate::sensitive_params::RegistrySensitiveParamsSource::from_registry(registry)
                .await
                .map_err(|error| {
                    CliWiringError::ConfigTree(format!(
                        "read component sensitive declarations: {error}"
                    ))
                })?,
        ),
        None => crate::sensitive_params::build_sensitive_params_source(workspace).await,
    };
    let observation_carrier_store = match contract218_runtime.as_ref() {
        Some(_) => Some(Arc::new(
            crate::observation_carriers::ObservationCarrierStore::open(workspace)
                .map_err(CliWiringError::ConfigTree)?,
        )),
        None => None,
    };
    let contract219_projector = match contract218_runtime.as_ref() {
        Some(runtime) => {
            let projector = crate::observation_projection::Contract219EventProjector::build(
                Arc::clone(&runtime.provider),
                Arc::clone(&runtime.ready_issuer),
                runtime.boot_id,
                Arc::clone(
                    observation_carrier_store
                        .as_ref()
                        .expect("C218 composition creates a carrier store"),
                ),
            )
            .await
            .map_err(CliWiringError::ConfigTree)?;
            projector
                .register_root_agent(root_uid.as_str())
                .await
                .map_err(CliWiringError::ConfigTree)?;
            Some(projector)
        }
        None => None,
    };

    // Step 2d — lazy runtime state & fire ledger (`<home>/.runtime/executions.db`, materialized
    // only when an execution exists) + shared EventBus -> TriggerBus dispatcher (`CONTRACT-260`).
    let execution_store = Arc::new(
        advance_scheduler::execution_store::ExecutionStateStore::open_lazy_for_home(workspace)
            .map_err(|error| {
                CliWiringError::ConfigTree(format!("open execution state store: {error}"))
            })?,
    );
    if let Ok(exec_sensitive) = execution_store.sensitive_params_by_owner() {
        if !exec_sensitive.is_empty() {
            sensitive_params_source.hydrate_execution_unions(
                exec_sensitive
                    .into_iter()
                    .map(|(owner, set)| (owner, set.into_iter().collect()))
                    .collect(),
            );
        }
    }
    let trigger_bus = Arc::new(advance_scheduler::TriggerBusDispatchImpl::new());

    // Step 3 — EventBus production.
    let event_jsonl_dir = workspace.join(".runtime/events/jsonl");
    let event_db_path = workspace.join(".runtime/events.db");
    let mut event_cfg = EventBusConfig::new(event_jsonl_dir, event_db_path);
    // PRD §15.3.18 default 8081 + operator port discovery deferred to a future
    // MODULE-019 wiring slice; OS-assigned port for both prod and tests here.
    event_cfg.websocket_addr = "127.0.0.1:0".parse().expect("hard-coded literal");
    let public_leak_detector: Arc<dyn LeakDetector> = Arc::new(DefaultLeakDetector::new());
    event_cfg.leak_detector = Some(Arc::clone(&public_leak_detector));
    event_cfg.trigger_bus_dispatch =
        Some(Arc::clone(&trigger_bus) as Arc<dyn advance_scheduler::contracts::TriggerBusDispatch>);
    // CONTRACT-217 activation: this source is seeded from durable declarations
    // and dynamically updated by the scheduler bridge after admission.
    event_cfg.sensitive_params_source = Some(sensitive_params_source.clone());
    event_cfg.observation_projector = contract219_projector
        .as_ref()
        .map(|projector| Arc::clone(projector) as Arc<dyn advance_event_bus::ObservationProjector>);
    let client_event_retention_days = event_cfg.jsonl_retention_days;
    let bus = if event_bus_ws {
        EventBus::new(event_cfg).await
    } else {
        // No `/events` / `/query` server; the read API and the broadcaster are unchanged.
        EventBus::new_without_server(event_cfg).await
    }
    .map_err(CliWiringError::EventBus)?;
    let bus_concrete: Arc<EventBus> = Arc::new(bus);
    probe_record!(probe, |record| {
        record.event_bus = Some(Arc::downgrade(&bus_concrete));
        if let Some(addr) = bus_concrete.server_addr() {
            record.listeners.push(("event_bus", addr));
        }
    });
    let event_bus_dyn: Arc<dyn EventBusEmit> = bus_concrete.clone();
    // From here on every failure returns what was started; nothing after this
    // point uses `?`.
    let mut started = HoldStoppers {
        event_bus: Some(Arc::clone(&bus_concrete)),
        ..HoldStoppers::default()
    };
    started.extension_secret_store = extension_secret_store.clone();
    // Slice m019-readapi (CONTRACT-185): derive the host-side read surface from the
    // SAME wired bus. `read_api()` returns a handle over internal clones (pool /
    // broadcaster / clock), NOT an `Arc<EventBus>`. `Some` for the production async bus.
    let observability_read_api = bus_concrete.read_api();
    let files_served = matches!(client_api_options, ClientApiOptions::Loopback { .. })
        && observability_read_api.is_some();
    // Lane cost-attribution: the durable per-agent / per-provider cost ledger over the SAME
    // bus's `events` table. Like `read_api()`, a pool clone — no strong ref to `bus_concrete`.
    let cost_ledger_for_api: Arc<dyn advance_shared_types::traits::CostLedgerQuery> =
        bus_concrete.cost_ledger();

    // Step 4 — cap-grant production. On failure, the started EventBus is handed
    // back with the error, so it is shut down rather than leaked.
    let agent_config_arg: Option<&Path> = if agent_yaml.is_some() {
        Some(agent_config.as_path())
    } else {
        None
    };
    let mut cap_grant = match register_cap_grant(
        builder.sqlite_index_handle(),
        event_bus_dyn.clone(),
        agent_config_arg,
        root_uid.clone(),
        Some(Duration::from_secs(60)), // sweeper tick
    ) {
        Ok(h) => h,
        Err(e) => {
            return Err(WiringFailure {
                error: CliWiringError::CapGrant(e).into(),
                partial: started,
            })
        }
    };
    // The sweeper task is stopped through `started` until the handles are returned.
    started.cap_grant_sweeper_handle = cap_grant.sweeper_handle.take();
    started.cap_grant_sweeper_arc = cap_grant.sweeper.clone();
    #[cfg(feature = "test-support")]
    if let Some(p) = probe.as_ref() {
        p.set_grant_store(&cap_grant.store);
    }

    // Step 4b (Phase-3 kickoff) — construct the live per-session RunManager,
    // wired to the EventBus's baked-in CostTracker so the cost gate reads the
    // accrued per-run cost (CONTRACT-181).
    // Stage-D (2026-06-19) — build the MODULE-015 auto-loop driver (Some iff the
    // workspace is a git repo; auto-mode needs per-iteration git checkpoints,
    // degrading like git_sync otherwise) and thread its CONTRACT-141
    // RoundAdvancer into the RunManager so a `auto:{agent-id}` complete_round
    // routes to the auto advancer (run.rs is_auto_mode gate). Wave-7 Lane B (2026-06-22) wires
    // the production scheduler tick-loop (`advance_scheduler::run_scheduler_tick_loop`
    // + `register_extension`, in `start.rs`); the Auto-mode start SUBCOMMAND that
    // populates the tick caller's session registry remains a harvest install point.
    //
    // SYS-AC-257: when `channels.notify` is configured, install the cap-channel
    // `CapChannelNotifySink` (→ `channel.raw_sent` on degrade/halt) IN PLACE OF the
    // `EventBusNotifySink` default — and it MUST happen HERE, BEFORE the driver is
    // cloned into the round-advancer below, because `install_notify_sink`'s
    // `Arc::try_unwrap` augment-before-share contract rejects an already-shared Arc.
    // The transport is a DEDICATED event-bus-wired `HttpEgress` (the daemon's
    // `ChannelRuntime` is built later in `start.rs`, after this clone — so
    // `cr.transport` is unavailable here; the notify sink is self-contained with its
    // own standalone subscription — MODULE-016 §3.8). On a notify-config `Err`, fail
    // CLOSED: the started EventBus and sweeper are handed back with the error and
    // stopped.
    let runtime_config = builder.config();
    let auto_loop_driver = match runtime_config.channels.notify.as_ref() {
        Some(notify) => {
            // Pass the dedicated transport BY MOVE so its two `event_bus_dyn` clones
            // (chain + egress) are released inside the call on an early `Err`.
            // AC-17: thread the live `security.*` source so the notify egress
            // chain hot-reloads its leak/SSRF/rate tunables + executor DNS timeout
            // (matches the LLM + channel egress chains — no production HTTP chain
            // left on defaults).
            let notify_transport = crate::channels_boot::build_egress_transport_with_security(
                event_bus_dyn.clone(),
                Some(builder.config_watcher() as Arc<dyn RuntimeConfigProvider>),
            );
            match crate::auto_wiring::build_auto_loop_driver_with_channel_notify(
                workspace,
                event_bus_dyn.clone(),
                notify_transport,
                root_colon.as_str(),
                notify,
            ) {
                Ok(driver) => driver,
                Err(e) => {
                    drop(cap_grant);
                    return Err(WiringFailure {
                        error: CliWiringError::AutoNotify(e).into(),
                        partial: started,
                    });
                }
            }
        }
        None => crate::auto_wiring::build_auto_loop_driver(workspace, event_bus_dyn.clone()),
    };
    // Wave-22 (autoloop-integ): feed the freshly-built auto driver the REAL
    // CostTrackerQuery + a ResultsWriter (production `build_auto_loop_driver`
    // wires NEITHER) via the augment-before-share `Arc::try_unwrap` augment. The
    // driver `Arc` is provably UNIQUE here — nothing clones `auto_loop_driver`
    // between its fresh bind above and its FIRST clone (the round-advancer
    // `auto_loop_driver.clone()` in the `run_manager` build below) — so `try_unwrap`
    // always succeeds; the Err arm is fail-CLOSED (the started EventBus and sweeper
    // are handed back and stopped). `bus_concrete.cost_tracker_query()` clones an
    // internal Arc (the same
    // one RunManager consumes below), so calling it here + at the RunManager build
    // is fine.
    // Pack lane P1: the same augment ALSO installs the composition-root
    // `PackEvaluatorResolver` (over the boot-time pack registry) — before P1 the
    // production driver had no evaluator resolver at all.
    let auto_loop_driver = match auto_loop_driver {
        Some(driver) => match crate::auto_wiring::install_auto_loop_integration_with_evaluator(
            driver,
            bus_concrete.cost_tracker_query(),
            workspace,
            pack_wiring.evaluator_resolver.clone() as Arc<dyn EvaluatorResolver>,
        ) {
            Ok(driver) => Some(driver),
            Err(e) => {
                drop(cap_grant);
                return Err(WiringFailure {
                    error: CliWiringError::AutoIntegration(e).into(),
                    partial: started,
                });
            }
        },
        None => None,
    };
    // Stage the one reply registry and one channel runtime at the composition
    // root. The channel runtime must exist before joint activation so C215's
    // typed renderer and legacy channel replies share its exact HttpEgress.
    let reply_registry = Arc::new(match agent_tree.as_ref() {
        Some(tree) => ReplyRegistry::new().with_tree(tree.clone()),
        None => ReplyRegistry::new(),
    });
    let channel_runtime_result = match channel_security_override {
        #[cfg(feature = "test-support")]
        Some(overrides) => {
            crate::channels_boot::build_channel_runtime_with_security_override_for_test(
                runtime_config.as_ref(),
                root_colon.as_str(),
                event_bus_dyn.clone(),
                builder.config_watcher(),
                overrides,
            )
        }
        #[cfg(not(feature = "test-support"))]
        Some(_) => unreachable!("channel security override is test-support only"),
        None => crate::channels_boot::build_channel_runtime_with_config(
            runtime_config.as_ref(),
            root_colon.as_str(),
            event_bus_dyn.clone(),
            builder.config_watcher(),
        ),
    };
    let channel_runtime = match channel_runtime_result {
        Ok(runtime) => runtime.map(Arc::new),
        Err(reason) => {
            drop(auto_loop_driver);
            drop(cap_grant);
            return Err(WiringFailure {
                error: CliWiringError::ChannelRuntime(reason).into(),
                partial: started,
            });
        }
    };

    // Wave-23 seam (e): one bridge + DynamicRouting allocation is shared by
    // protected await dispatch, send/notify, and every per-child loop.
    let (perchild_bridge, perchild_routing): (
        Option<Arc<AgentIdBridge>>,
        Option<Arc<DynamicRouting>>,
    ) = if declares_messaging {
        let bare_tree: Arc<dyn AgentTreeReader> = agent_tree
            .clone()
            .expect("declares_messaging ⇒ agent_tree built (declares_fs || declares_messaging)");
        let bridge = Arc::new(AgentIdBridge::from_pairs([(
            root_colon.clone(),
            root_uid.clone(),
        )]));
        let routing = Arc::new(DynamicRouting::new(bare_tree));
        routing.seed_root(root_colon.as_str());
        (Some(bridge), Some(routing))
    } else {
        (None, None)
    };

    // Consume the pre-EventBus factories exactly once. Nothing becomes
    // listener/runtime-visible until every C215+C216 provider injection has
    // succeeded and the move-only joint publication authority is consumed as
    // activation's final operation.
    let progress_lifecycle = if declares_messaging {
        let staging = progress_lifecycle_staging
            .expect("declares_messaging stages exactly one progress lifecycle graph");
        let progress_egress = channel_runtime
            .as_ref()
            .map(|runtime| runtime.progress_egress.clone())
            .unwrap_or_else(|| {
                crate::channels_boot::build_progress_egress_with_security(
                    event_bus_dyn.clone(),
                    Some(builder.config_watcher() as Arc<dyn RuntimeConfigProvider>),
                )
            });
        match activate_progress_lifecycle(
            staging,
            progress_egress,
            channel_runtime.as_deref(),
            reply_registry.clone(),
            perchild_bridge
                .as_ref()
                .expect("messaging bridge staged before activation")
                .clone(),
            event_bus_dyn.clone(),
            runtime_config.security.action_validator.max_message_size,
            None,
            Arc::clone(&evidence_ids),
        ) {
            Ok(activation) => Some(activation),
            Err(error) => {
                drop(channel_runtime);
                drop(auto_loop_driver);
                drop(cap_grant);
                return Err(WiringFailure {
                    error: CliWiringError::ProgressLifecycle(error.code()).into(),
                    partial: started,
                });
            }
        }
    } else {
        debug_assert!(progress_lifecycle_staging.is_none());
        None
    };
    probe_record!(probe, |record| record.execution_ingress =
        progress_lifecycle
            .as_ref()
            .map(|activation| Arc::downgrade(&activation.execution_ingress)));
    let messaging_store = progress_lifecycle
        .as_ref()
        .map(|activation| activation.mailbox_store.clone());
    let client_ingress_store = messaging_store
        .clone()
        .unwrap_or_else(|| Arc::new(MailboxStore::new(DEFAULT_CAPACITY)));

    // Build the await manager only after protected MailboxStore activation.
    // `build_await_messaging_chain` installs its concrete dispatcher as the
    // TurnMailboxDispatchPort, so fan-out uses the same C216 registry/store.
    let (await_manager, await_session_ref, await_dispatcher): (
        Option<Arc<AwaitSessionManagerImpl>>,
        Option<Arc<dyn AwaitSessionRef>>,
        Option<Arc<advance_messaging::MailboxDispatcherImpl>>,
    ) = if declares_messaging {
        let arm_snapshot: Arc<dyn AgentTreeSnapshot> = agent_tree
            .clone()
            .expect("declares_messaging ⇒ agent_tree built");
        let (manager, aref, dispatcher) = crate::await_wiring::build_await_messaging_chain(
            messaging_store
                .as_ref()
                .expect("joint activation yields protected mailbox store")
                .clone(),
            perchild_routing
                .as_ref()
                .expect("messaging routing staged before activation")
                .clone() as Arc<dyn AgentTreeReader>,
            event_bus_dyn.clone(),
            perchild_bridge.clone(),
            Some(arm_snapshot),
        );
        (Some(manager), Some(aref), Some(dispatcher))
    } else {
        (None, None, None)
    };

    let turn_control = Arc::new(advance_scheduler::TurnControlRegistry::new());
    turn_control.register_aliases(&[root_uid.as_str(), root.handle.as_str(), root_colon.as_str()]);
    let run_manager = {
        let mut rm = RunManager::new(event_bus_dyn.clone())
            .with_cost_tracker(bus_concrete.cost_tracker_query())
            .with_turn_cancel_port(Arc::clone(&turn_control)
                as Arc<dyn advance_shared_types::turn_cancel::TurnCancelPort>);
        if let Some(driver) = auto_loop_driver.clone() {
            rm = rm.with_round_advancer(crate::auto_wiring::build_auto_round_advancer(driver));
        }
        // await-leg B-2: prod parity for pause/cancel-while-suspended — without the
        // ref, those ops on a Suspended run return
        // PermissionDenied("await-session-ref-not-configured").
        if let Some(aref) = await_session_ref {
            rm = rm.with_await_session_ref(aref);
        }
        if let Some(tree) = agent_tree.as_ref() {
            let snapshot: Arc<dyn AgentTreeSnapshot> = tree.clone();
            rm = rm.with_agent_tree(snapshot);
        }
        // Wave-24 `req270-sink`: compose CONTRACT-184 `RunCompletionSink` at the
        // composition root, gated on messaging (`await_manager` Some). MODULE-008
        // `complete_run` fires the sink on `run.completed`; the MODULE-007
        // `ComponentResolutionSink` resolves the matching `ComponentFinished` await
        // slot status-only. Borrow (`as_ref`) — `await_manager` survives to the
        // step-5 host-fn registration below. HONEST scope: no reachable production
        // driver produces a colon-free component `task_id` yet (a submitted
        // component creates no run; auto-settle's colon `task_id` is short-circuited
        // in the sink), so REQ-270 stays Partial — this composes the sink for a
        // future component-completion driver lane (MODULE-007 §3.6:1099/:1100).
        if let Some(mgr) = await_manager.as_ref() {
            rm = rm
                .with_run_completion_sink(Arc::new(ComponentResolutionSink::new(Arc::clone(mgr))));
        }
        Arc::new(rm)
    };
    probe_record!(probe, |record| record.run_manager =
        Some(Arc::downgrade(&run_manager)));
    let run_config = run_config_from(&builder.config().run_budget);

    // Step 5 — register the pre-build providers into the builder's registry.
    // Each is gated on `.agent/config.yaml` declaring the capability active,
    // except `genui`: L0 registration is `RuntimeConfig.genui.enabled` only
    // (intentional two-gate — yaml still produces the CapRequest via
    // KNOWN_CAPABILITIES; flag-off + yaml-on is typed absence at inject).
    // None of these calls are fallible (the fallible fs setup ran in step 2b),
    // so no EventBus-shutdown error path is needed in this block.
    let registry = builder.host_registry();
    let cfg = builder.config();
    if cfg.genui.enabled {
        register_agent_genui(&*registry, cfg.genui.max_document_bytes);
        crate::callables::register_genui_callables(
            &*builder.callable_registry(),
            cfg.genui.max_document_bytes,
        );
    }

    // 5-spawn — 011 (Wave-11 Lane B, 2026-06-23): register the cap-lifecycle spawn
    // host-fns over the SHARED `agent_tree` so a sub-agent spawn records a `Sub`
    // node into the SAME `AgentTreeStore` consumed downstream. Gated on the tree
    // EXISTING (`declares_fs || declares_messaging`) — recording into the tree keeps
    // it accurate for ALL its consumers: the fs path's `agent_tree_snapshot` (the
    // assembler's `# Available Delegates`, set only under `declares_fs` above) AND the
    // messaging dispatcher's `AgentTreeReader`. For a messaging-ONLY agent the snapshot
    // is `None`, so the registration is dormant-over-the-dispatcher-tree (harmless).
    // `with_template_resolver` (NOT `::new`) so `spawn-agent-from-template` resolves the
    // runtime builtins instead of failing `InvalidConfig` (no-resolver); spawn-sub /
    // spawn-child (`template_ref: None`) bypass the resolver. The full
    // `register_agent_lifecycle` bundle (terminate / checkpoint / rollback / submit) +
    // the pack-tier resolver are mainline. Wave-23 lifted `"lifecycle"` INTO
    // `agent_config::KNOWN_CAPABILITIES`, so a declaring guest links the interface AND
    // the `PerChildLoopManager` observer (attached below) makes the spawned child a
    // LIVE served agent; the build-lane witness (`crates/cli/tests/spawn_wiring_011.rs`)
    // still drives the registered handler directly.
    // Wave-12 Lane C: the decomposition store shares the SAME `AgentTreeStore` (it
    // wraps it), so the assembler's `CapDecompositionReader` reads exactly what the
    // decomposition host-fns record. Declared here so the `WiringHandles`
    // construction below can expose it; assigned inside the same `agent_tree.is_some()`
    // gate as spawn (`declares_fs || declares_messaging`).
    let mut decomposition_store: Option<Arc<DefaultDecompositionStore>> = None;
    // Wave-23 seam (d): retained so `WiringHandles` can expose it (post-build
    // runtime binding + shutdown drain).
    let mut perchild_manager: Option<Arc<PerChildLoopManager>> = None;
    // Agents family (CONTRACT-190): retain the production spawner so the client-facing agent
    // CRUD adapter creates children through the SAME spawn path (serve observer included) a
    // guest `spawn-child` takes.
    let mut agent_spawner: Option<Arc<dyn Spawner>> = None;
    // W24 seam (f): the shared crash-cascade sink, retained so `WiringHandles` can
    // attach it to the ROOT loop in `start.rs` (each spawned CHILD loop already gets
    // it via `PerChildLoopManager::with_crash_sink`).
    let mut perchild_crash_sink: Option<Arc<dyn advance_scheduler::hook::CrashCascadeSink>> = None;

    if let Some(tree) = agent_tree.as_ref() {
        // Pack lane P1: the chained resolver — a guest `spawn-child`
        // may name an installed pack template by FQ ref.
        let spawner_concrete = DefaultSpawner::with_template_resolver(
            (**tree).clone(),
            Arc::new(EffectiveSubsetGate::new(effective.clone())),
            template_resolver.clone(),
        );
        // Wave-23 seam (d): when messaging is wired (so the shared routing/bridge/
        // store exist), build the PerChildLoopManager and attach it as the spawner's
        // observer — a runtime spawn then delegates the child grant, registers colon
        // routing + the id-bridge pair, and serves a per-agent loop. Its
        // runtime/injector are late-bound after `builder.build()` (below).
        //
        // PRECONDITION — per-child liveness requires `lifecycle` AND `messaging`
        // (audit r9): the child serve loop POLLS A MAILBOX and seams (d)/(e) are the
        // messaging id-chain (store + `DynamicRouting` + `AgentIdBridge`), so a live
        // child is meaningless without the messaging transport (no mailbox to serve,
        // no way for a parent to reach the child). A `lifecycle`-only agent (declares
        // `lifecycle` but not `messaging`) therefore takes the `else` branch below:
        // `spawn-child` still records the tree node, but there is no transport to
        // serve it — the correct, not-silently-dropped outcome (§3.6 gap row).
        let spawner: Arc<dyn Spawner> = if let (Some(store), Some(routing), Some(bridge)) = (
            messaging_store.as_ref(),
            perchild_routing.as_ref(),
            perchild_bridge.as_ref(),
        ) {
            let key_resolver: KeyResolver = {
                let keys_tree = (**tree).clone();
                Arc::new(move |bare: &str| crate::agent_config::mailbox_key_for(&keys_tree, bare))
            };
            // W24 seam (f): one shared crash-cascade sink built from the tree +
            // mailbox store + the SAME bare→colon resolver. It resolves the crashing
            // agent's parent DYNAMICALLY, so one instance serves root + all children.
            let crash_sink = crate::crash_cascade::build_crash_cascade_sink_with_log(
                (**tree).clone(),
                store.clone(),
                {
                    let keys_tree = (**tree).clone();
                    move |bare: &str| crate::agent_config::mailbox_key_for(&keys_tree, bare)
                },
                log.clone(),
            );
            perchild_crash_sink = Some(crash_sink.clone());
            let mgr = Arc::new(
                PerChildLoopManager::new(
                    store.clone(),
                    event_bus_dyn.clone(),
                    routing.clone(),
                    bridge.clone(),
                    Some(cap_grant.store.clone()),
                    (**tree).clone(),
                    tokio::runtime::Handle::current(),
                    key_resolver,
                )
                .with_progress_lifecycle(
                    progress_lifecycle
                        .as_ref()
                        .expect("per-child messaging requires joint activation")
                        .action_dispatcher
                        .clone(),
                    progress_lifecycle
                        .as_ref()
                        .expect("per-child messaging requires joint activation")
                        .execution_boundary
                        .clone(),
                )
                .with_crash_sink(crash_sink)
                .with_turn_control(Arc::clone(&turn_control))
                .with_reply_registry(reply_registry.clone())
                .with_log(log.clone()),
            );
            perchild_manager = Some(mgr.clone());
            started.perchild_manager = Some(mgr.clone());
            probe_record!(probe, |record| record.perchild_manager =
                Some(Arc::downgrade(&mgr)));
            let observer: Arc<dyn SpawnObserver> = mgr;
            Arc::new(spawner_concrete.with_spawn_observer(observer))
        } else {
            // No messaging chain (a `lifecycle`-only agent, or no agent-tree): the
            // spawner stays observer-less — `spawn-child` records the tree node but
            // no serve loop/routing is attached (there is no mailbox transport to
            // serve). Per-child liveness is a `lifecycle` + `messaging` config.
            Arc::new(spawner_concrete)
        };
        agent_spawner = Some(Arc::clone(&spawner));
        register_agent_spawn(&*registry, spawner);
        // Git-family PR-4: bind DefaultCheckpointController so the checkpoint /
        // rollback-to-checkpoint / list-checkpoints WIT fns run on the same
        // NamedCheckpoint + WorkspaceRollback the Client API write path uses.
        // Gated on a Ready repository (create/rollback need refs/heads/main).
        if git_repo_status.is_ready() {
            if let (Ok(named), Ok(rollback)) = (
                advance_git::DefaultNamedCheckpoint::new(workspace.to_path_buf()),
                advance_git::DefaultWorkspaceRollback::with_event_bus(
                    workspace.to_path_buf(),
                    event_bus_dyn.clone(),
                ),
            ) {
                let gate = Arc::new(crate::lifecycle_git::NamedCheckpointAdapter::new(named));
                let rb_gate = Arc::new(crate::lifecycle_git::WorkspaceRollbackAdapter::new(
                    rollback,
                ));
                let controller = Arc::new(DefaultCheckpointController::new(
                    (**tree).clone(),
                    gate,
                    Arc::clone(&rb_gate) as Arc<dyn cap_lifecycle::WorkspaceRollbackGate>,
                ));
                let rb_controller =
                    Arc::new(DefaultRollbackController::new((**tree).clone(), rb_gate));
                register_agent_checkpoints(&*registry, (**tree).clone(), controller, rb_controller);
            }
        }
        // Wave-12 Lane C: register the 3 decomposition host-fns over a
        // `DefaultDecompositionStore` sharing THIS tree + the real `event_bus_dyn`,
        // so `submit-decomposition` / `update-subtask-status` record state the
        // assembler's Tier-2 ⑭ "Active Task Decomposition" section reads, and
        // product-emit `task.decomposed` / `task.subtask_updated`. Wave-23's
        // whole-capability `"lifecycle"` lift makes these op names LINKABLE, but only
        // the spawn leg is served — the decomposition ops stay unexercised by shipped
        // guests; safe ALONGSIDE `register_agent_spawn` (disjoint op names). Witness
        // `crates/cli/tests/decomposition_wiring_172.rs`.
        let decomp_store = Arc::new(DefaultDecompositionStore::new((**tree).clone()));
        register_agent_decomposition(&*registry, decomp_store.clone(), event_bus_dyn.clone());
        decomposition_store = Some(decomp_store);
    }

    // 5-msg — await-leg B-2 (2026-06-22): register the messaging host-fns
    // (await-replies + heartbeat) with the production `RunManagerSuspendSink` so a
    // parked await drives the M008 Run suspend/resume lifecycle. Gated on
    // `declares_messaging` (the chain + ref were built above; `await_manager` is the
    // surviving `Arc::clone`). Closes MODULE-007 §3.6 R9. await-leg B-4a (2026-06-22)
    // added `"messaging"` to `agent_config::KNOWN_CAPABILITIES`, so a `messaging`-
    // declaring guest now LINKS these host fns (this L0 registration ↔ the injected
    // CapRequest read the SAME config). DORMANT only for shipped agents (none declare
    // messaging).
    // Wave-24 `req270-sink`: capture a handle clone BEFORE the `if let Some` below
    // consumes `await_manager`, so `WiringHandles.await_manager` can expose the
    // composition-root manager to the composition-root witness. Cheap `Option<Arc>`
    // clone; `None` on the non-messaging daemon.
    let await_manager_handle = await_manager.clone();
    if let Some(manager) = await_manager {
        let sink: Arc<dyn RunSuspendSink> = Arc::new(
            crate::await_wiring::RunManagerSuspendSink::new(Arc::clone(&run_manager)),
        );
        let pl = progress_lifecycle
            .as_ref()
            .expect("messaging host functions require joint activation");
        pl.routed_sink.bind_direct_turn_reply_completer(Arc::new(
            advance_reply_tracker::DirectTurnReplyCompleter::new(
                Arc::downgrade(&manager),
                Some(pl.reply_routing.clone()),
            ),
        ));
        crate::callables::register_messaging_callables(
            &*builder.callable_registry(),
            crate::callables::MessagingCallableDeps {
                manager: Arc::clone(&manager),
                run_suspend_sink: Some(Arc::clone(&sink)),
                turn_reply: Some(pl.reply_routing.clone()),
            },
        );
        // await-leg B-3 (2026-06-22): register the WASM `send` host-fn (the
        // child→parent reply ingress → MODULE-007 `on_reply`, else M006 mailbox
        // delivery) alongside await-replies/heartbeat, under the SAME
        // `declares_messaging` gate. `Arc::clone(&manager)` because the
        // `_with_suspend_sink` call below consumes `manager`. As of B-4a the path is
        // guest-linkable (a `send`-importing guest resolves `send` here); DORMANT only
        // for shipped agents (no shipped config/row declares `messaging`).
        register_send_host_fn_with_turn_reply_routing(
            &*registry,
            Arc::clone(&manager),
            pl.reply_routing.clone(),
        );
        register_reply_tracker_host_fns_with_suspend_sink(
            &*registry,
            manager,
            event_bus_dyn.clone(),
            Some(sink),
        );
        // Wave-20 Lane `messagingabi` (M006-AC-02/AC-15): register the guest-
        // callable `notify` host-fns (notify-agent + notify-channel) against the
        // SAME bridge-carrying dispatcher the await chain uses (one store, one
        // tree, one bridge — no orphan store between await and notify). The
        // `import notify` on `world advance-host-with-capabilities` + the injector
        // typed-notify path make a notify-importing guest link + call these. As
        // with `send`, DORMANT for shipped agents (none declare `messaging`).
        if let Some(dispatcher) = await_dispatcher {
            let (notify_leak, _, _) = crate::channels_boot::live_security_components(Some(
                builder.config_watcher() as Arc<dyn RuntimeConfigProvider>,
            ));
            let notify_leak: Arc<dyn LeakDetector> = notify_leak;
            advance_messaging::register_notify_host_fns_with_leak_detector(
                &*registry,
                dispatcher.clone() as Arc<dyn advance_messaging::MailboxDispatcher>,
                Some(notify_leak.clone()),
            );
            advance_messaging::register_notify_channel_host_fn_with_leak_detector(
                &*registry,
                dispatcher as Arc<dyn advance_messaging::ChannelNotifier>,
                Some(notify_leak),
            );
        }
    }

    // 5a — cap-secrets (real store; `needs_key` guarantees `Some`).
    // Wave-18 Lane-3 (MODULE-012-AC-15): `register_secrets_capability` selects the
    // GATED `secret-exists` handler over a `DeclaredDependencyPolicy` when the
    // operator declares `secrets.dependencies` (keyed on the bare cap
    // `ctx.agent_id`, e.g. `root`), else the permissive handler
    // (byte-identical to pre-Wave-18 — the gate is operator-opt-in).
    if declares_secrets {
        let store = secret_store
            .as_ref()
            .expect("needs_key ⇒ Some when secrets declared")
            .clone();
        register_secrets_capability(&*registry, store, &builder.config().secrets);
    }

    // 5b — cap-fs (resolver + schema built in step 2b).
    // Slice BS-3: wire git_sync (so agent writes produce CommitType::Turn commits)
    // IF the workspace is a git repo. `DefaultGitCommitQueue::spawn` OPENS (does not
    // create) the repo; on a non-repo workspace it errors → degrade gracefully
    // (register without git_sync, no commits — identical to pre-BS-3). The queue is
    // held in `WiringHandles` for the runtime lifetime (its Drop drains the worker).
    // The db/workspace/tree trio stays all-None (the slice-C invariant); git_sync is
    // independent (slice-D).
    // Wave-10 Lane C: HOIST the git commit queue. ONE `DefaultGitCommitQueue`
    // per workspace, shared by cap-fs `git_sync` (below) AND the cap-skills
    // lifecycle coordinator (5c) — `commit_queue.rs:31` warns that two queues
    // on the same repo race the shared index. Spawned when fs OR skills is
    // declared (a skills-only agent still needs `turn` commits for skill
    // changes). Bus-wired so every successful commit emits `git.commit`
    // (MODULE-003-AC-25). `Err` (workspace not a bootstrapped git repo) → `None`
    // → degrade (no commits), identical to pre-Wave-10. Built AFTER the earlier
    // auto-notify error path (so only the `builder.build()` error path sees it
    // live + drops it).
    let contractors_surface_active = declares(cap_contractors::CONTRACTORS_CAPABILITY)
        || matches!(
            client_api_options,
            ClientApiOptions::Loopback {
                admission: Admission::SameUserLoopbackWithSecret,
                ..
            }
        );
    let live_contractors: Option<Arc<crate::client_api_contractors::LiveContractorsActivation>> =
        if contractors_surface_active {
            Some(Arc::new(
                crate::client_api_contractors::LiveContractorsActivation::new(
                    workspace.to_path_buf(),
                    root_uid.clone(),
                    Arc::clone(&cap_grant.store),
                    declares(cap_contractors::CONTRACTORS_CAPABILITY),
                ),
            ))
        } else {
            None
        };
    let wants_git_queue =
        declares_fs || declares_skills || files_served || contractors_surface_active;
    let git_config: Arc<dyn GitConfigProvider> = {
        let git = &builder.config().git;
        match StaticGitConfigProvider::new(git.gc_interval_hours, git.max_tracked_file_mb) {
            Ok(provider) => Arc::new(provider),
            Err(_) => Arc::new(StaticGitConfigProvider::defaults()),
        }
    };
    let git_config_for_gc = Arc::clone(&git_config);
    let git_queue_owner: Option<Arc<DefaultGitCommitQueue>> = if wants_git_queue {
        match DefaultGitCommitQueue::spawn_with_config_and_event_bus(
            workspace.to_path_buf(),
            git_config,
            event_bus_dyn.clone(),
        ) {
            Ok(queue) => Some(Arc::new(queue)),
            Err(_) => None, // workspace is not a (bootstrapped) git repo → no commits
        }
    } else {
        None
    };
    let git_queue_handle: Option<Arc<DefaultGitCommitQueue>> = if declares_fs || declares_skills {
        git_queue_owner.clone()
    } else {
        None
    };
    started.git_queue = git_queue_owner.clone();
    probe_record!(probe, |record| record.git_queue =
        git_queue_handle.as_ref().map(Arc::downgrade));
    #[cfg(feature = "test-support")]
    {
        if fail_after_git_queue {
            return Err(WiringFailure {
                error: CliWiringError::ConfigTree(crate::test_support::WIRING_FAILPOINT.into())
                    .into(),
                partial: started,
            });
        }
    }
    // Entity-data lane E1: the cap-fs primitives the `data` host tool writes through are the
    // SAME instances the `fs.*` handlers use (one `.meta.yaml` maintainer = one write lock).
    let mut data_fs_parts: Option<crate::data_wiring::DataFsParts> = None;
    // Lane E3: the built `DataStore`, handed to the Client API's entities family below.
    let mut data_store_for_api: Option<Arc<cap_data::DataStore>> = None;
    let mut meta_maintainer: Option<Arc<MetaMaintainer>> = None;
    // The model-facing `read` sizes its page to the window of the model the agent chats on
    // (MODULE-002). The gateway that knows it is built below: the page size reads it through
    // this slot once it is set, and is the smallest page until then. The slot holds it weakly,
    // as the callable dispatcher does: the gateway holds the callable registry the `read` is
    // in (through its callable catalog), so a strong hold would keep both alive past the host.
    let read_page_gateway: Arc<std::sync::OnceLock<std::sync::Weak<LlmGateway>>> =
        Arc::new(std::sync::OnceLock::new());
    if let Some((resolver, schema)) = fs_handles {
        // cap-fs git_sync consumes the SHARED queue handle (clone) when present.
        let git_sync: Option<Arc<dyn GitSync>> = git_queue_handle.clone().map(|queue| {
            let queue_trait: Arc<dyn GitCommitQueue> = queue;
            Arc::new(Adv003GitSync::new(queue_trait)) as Arc<dyn GitSync>
        });
        let atomic_writer: Arc<dyn AtomicWriter> = Arc::new(DefaultAtomicWriter);
        let maintainer = Arc::new(MetaMaintainer::new(
            Arc::clone(&schema),
            Arc::clone(&atomic_writer),
        ));
        meta_maintainer = Some(Arc::clone(&maintainer));
        let direct_fs = register_agent_fs_with_maintainer(
            &*registry,
            Arc::clone(&resolver),
            event_bus_dyn.clone(),
            Arc::clone(&schema),
            Arc::new(GitFileHistoryProvider::new(workspace.to_path_buf())),
            Arc::clone(&atomic_writer),
            Some(FS_PREVIEW_MAX_BYTES),
            None, // db_sync
            None, // workspace_root
            None, // agent_tree
            git_sync.clone(),
            Arc::clone(&maintainer),
        );
        let page_gateway = Arc::clone(&read_page_gateway);
        // `read` on `.agent/skills/<name>/SKILL.md` falls back to the SKILL.md an installed
        // pack ships (the `# Available Skills` section lists pack skills under that path).
        // Weak: the callable registry must not keep the pack runtime alive.
        let pack_docs_runtime = Arc::downgrade(&pack_runtime);
        let pack_skill_docs: crate::callables::PackSkillDocs = Arc::new(move |name: &str| {
            pack_docs_runtime
                .upgrade()?
                .skill_docs()
                .into_iter()
                .find_map(|(skill, doc)| (skill == name).then_some(doc))
        });
        crate::callables::register_fs_callables_with_pack_skills(
            &*builder.callable_registry(),
            &direct_fs,
            crate::callables::FsReadPaging {
                resolver: Arc::clone(&resolver),
                emitter: event_bus_dyn.clone(),
                page_tokens: Arc::new(move |agent_id: &str| {
                    let gateway = page_gateway.get().and_then(std::sync::Weak::upgrade);
                    crate::callables::read_page_tokens(gateway.and_then(|gateway| {
                        let chat = gateway.chat_model_for(agent_id)?;
                        match chat.window {
                            Some((window, _)) => Some(window as usize),
                            None => advance_shared_types::model_window::family_context_window(
                                &chat.model,
                            ),
                        }
                    }))
                }),
            },
            Some(pack_skill_docs),
        );
        data_fs_parts = Some(crate::data_wiring::DataFsParts {
            workspace_root: workspace.to_path_buf(),
            resolver,
            schema,
            writer: atomic_writer,
            maintainer,
            git_sync,
            history: Arc::new(GitFileHistoryProvider::new(workspace.to_path_buf())),
        });
    } else if files_served {
        let schema_path = workspace.join(".agent/meta-schema.yaml");
        let schema = match MetaSchemaLoader::load_from_disk(&schema_path) {
            Ok(loader) => Arc::new(loader),
            Err(_) => Arc::new(MetaSchemaLoader::new_with_default(schema_path)),
        };
        let atomic_writer: Arc<dyn AtomicWriter> = Arc::new(DefaultAtomicWriter);
        meta_maintainer = Some(Arc::new(MetaMaintainer::new(schema, atomic_writer)));
    }
    let files_core: Option<Arc<OperatorFiles>> = if files_served {
        if let Some(maintainer) = meta_maintainer.as_ref() {
            let files_state = crate::client_api_files::files_state_path(state_root, workspace);
            let vcs: Arc<dyn cap_fs::operator::VcsReadPort> =
                Arc::new(GitVcsReadPort::new(workspace.to_path_buf()));
            let lane: Option<Arc<dyn UserCommitLane>> = git_queue_owner
                .clone()
                .map(|queue| queue as Arc<dyn UserCommitLane>);
            match OperatorFiles::open(OperatorFilesConfig {
                home: workspace.to_path_buf(),
                files_state,
                limits: OperatorLimits::default(),
                vcs: Some(vcs),
                maintainer: Some(Arc::clone(maintainer)),
                lane,
            })
            .await
            {
                Ok(core) => Some(core),
                Err(error) => {
                    log.err(
                        log_keys::FILES_CORE_UNAVAILABLE,
                        format!("advance: WARN files core not started: {error}"),
                    );
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };
    if git_queue_owner.is_some() {
        started.files_retry = files_core.clone();
    }
    probe_record!(probe, |record| {
        record.files_core = files_core.as_ref().map(Arc::downgrade);
        record.meta_maintainer = meta_maintainer.as_ref().map(Arc::downgrade);
    });

    // 5c — cap-skills (single-agent provider rooted at `<workspace>/.agent`).
    // skills-J26 reader satellite: SINGLE-SOURCE the skills root. One
    // `workspace.join(".agent")` literal feeds BOTH the provider (write path) AND
    // the context-assembler's `DiskSkillSummaryReader` (read path, via
    // `WiringHandles.skills_root`), so the two can never desync. Gated on
    // `declares_skills` (the same predicate that registers the provider) → a
    // no-skills-cap agent gets `skills_root: None` → `StubSkillSummary`.
    let mut skill_turn_runtime_handle: Option<Arc<cap_skills::SkillTurnRuntime>> = None;
    let skills_root: Option<PathBuf> = if declares_skills {
        let skills_agent_root = workspace.join(".agent");
        // slice wave6-laneB (leg 3): point the candidate consumer at
        // `<ws>/.agent/memory` — the SAME flat `_skill_candidates.jsonl` the
        // MODULE-011 L6 producer writes (leg 2, via `attach_l6`'s `mem_root`).
        // This is the memory root, NOT the skills `agent_root` (`<ws>/.agent`).
        let candidate_dir = workspace.join(".agent").join("memory");
        let provider = Arc::new(
            SingleAgentSkillStoreProvider::new(root_uid.as_str(), skills_agent_root.clone())
                .with_candidate_dir(candidate_dir),
        );
        // Wave-10 Lane C (076/077): when the shared git commit queue exists, wire
        // the persistence coordinator — sharing the provider's resolved store so
        // all 8 skills host-fns serialize on one mutex — so a successful agent
        // activate/rollback emits `skill.activated` / `skill.rolled_back` + a
        // `commit_type: turn` commit. Without a queue (non-git workspace), fall
        // back to the event-less registration (byte-identical to pre-Wave-10).
        match git_queue_handle.clone() {
            Some(queue) => {
                let shared = provider
                    .get(root_uid.as_str())
                    .await
                    .expect("single-agent provider resolves its own id");
                let queue_trait: Arc<dyn GitCommitQueue> = queue;
                // Wave-18 Lane 2 (MODULE-017-AC-06, record side): when an auto-loop
                // driver exists, register the pre-activation observer so an agent
                // `activate-skill` snapshots the prior version into the driver's
                // iteration tracker BEFORE the store mutation — the record half of the
                // discard→rollback bridge. No driver ⇒ byte-identical to pre-Wave-18.
                let mut coord = cap_skills::SkillPersistenceCoordinator::with_shared_store(
                    root_uid.clone(),
                    skills_agent_root.clone(),
                    Arc::clone(&shared),
                    queue_trait,
                    event_bus_dyn.clone(),
                );
                if let Some(driver) = &auto_loop_driver {
                    coord = coord.with_pre_activation_observer(
                        crate::skill_rollback_bridge::build_pre_activation_observer(driver),
                    );
                }
                let coordinator = Arc::new(coord);
                // Wave-18 Lane 2 (MODULE-017-AC-07 + MODULE-003-AC-21, write side):
                // late-bind the write-side bridge into the driver so an iteration
                // discard restores the skill via the SAME coordinator on the
                // `Initiator::AutoLoop` (micro) lane — a `[micro]` commit durable BEFORE
                // the `skill.rolled_back` / `skill.deleted` event. OnceLock setter: the
                // driver Arc was already cloned into the round-advancer above, and the
                // late-bind is visible through every clone (Wave-12 ContextAssembler
                // precedent). Closes the Wave-17 strict-hold (no production
                // `impl SkillRollback`).
                if let Some(driver) = &auto_loop_driver {
                    driver.set_skill_rollback(
                        crate::skill_rollback_bridge::build_auto_skill_rollback_bridge(
                            Arc::clone(&coordinator),
                            Arc::clone(&shared),
                        ),
                    );
                }
                let turn_persistence_driver =
                    build_skill_turn_persistence(Arc::clone(&shared), Arc::clone(&coordinator));
                let health_flush: Arc<dyn cap_skills::SkillHealthFlush> =
                    Arc::new(cap_skills::CapMemorySkillHealthFlush::new(
                        workspace.join(".agent").join("memory"),
                    ));
                let turn_runtime = Arc::new(cap_skills::SkillTurnRuntime::new(
                    root_uid.as_str(),
                    skills_agent_root.clone(),
                    Arc::clone(&shared),
                    turn_persistence_driver,
                    event_bus_dyn.clone(),
                    health_flush,
                    workspace.join(".agent").join("memory"),
                ));
                skill_turn_runtime_handle = Some(Arc::clone(&turn_runtime));
                cap_skills::register_agent_skills_with_turn_runtime(
                    &*registry,
                    provider,
                    coordinator,
                    turn_runtime,
                );
            }
            None => {
                cap_skills::register_agent_skills(&*registry, provider);
            }
        }
        Some(skills_agent_root)
    } else {
        None
    };

    // 5d — cap-memory. Backbone Step 3: register the PERSISTENT store opened in
    // step 2c (rooted at `<ws>/.agent/memory`) so the WIT remember/recall/forget/
    // recall-at handlers read+write durable per-agent `knowledge.jsonl` across
    // restarts (MODULE-011-AC-39). The fallible `open()` already ran pre-EventBus;
    // this registration is infallible (no teardown path needed). B1 (ADVERSARIAL-r7):
    // clone (not move) so the SAME `Arc<MemoryStore>` is also returned in
    // `WiringHandles.memory_store` for the context-assembler to share (one store,
    // one hydration, one handle — no second `open()`).
    if let Some(store) = &memory_store {
        if let Some(queue) = git_queue_owner.as_ref() {
            let mut stage_set: std::collections::BTreeSet<PathBuf> = memory_migration
                .tracked_paths_to_stage
                .into_iter()
                .collect();
            let mut found_residual_legacy = false;
            for rel in advance_git::tracked_files_under_dir(workspace, ".agent/memory") {
                let mut comps = rel.components();
                let dot_agent = comps.next().and_then(|c| c.as_os_str().to_str());
                let mem_comp = comps.next().and_then(|c| c.as_os_str().to_str());
                let sub_dir = comps.next().and_then(|c| c.as_os_str().to_str());
                let has_leaf = comps.next().is_some();
                if dot_agent == Some(".agent") && mem_comp == Some("memory") && has_leaf {
                    if let Some(slug_dir) = sub_dir {
                        if cap_memory::looks_like_slug_dir_name(slug_dir)
                            && !workspace.join(".agent/memory").join(slug_dir).exists()
                        {
                            stage_set.insert(workspace.join(&rel));
                            found_residual_legacy = true;
                        }
                    }
                }
            }
            if found_residual_legacy {
                for (_, agent_ws) in &known_memory_agents {
                    let mem_dir = agent_ws.join(".agent/memory");
                    for name in [cap_memory::KNOWLEDGE_JSONL_FILENAME, "_knowledge_map.yaml"] {
                        let p = mem_dir.join(name);
                        if p.is_file() {
                            stage_set.insert(p);
                        }
                    }
                    let synth_dir = mem_dir.join("syntheses");
                    if let Ok(rd) = std::fs::read_dir(&synth_dir) {
                        for entry in rd.flatten() {
                            let p = entry.path();
                            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("md") {
                                stage_set.insert(p);
                            }
                        }
                    }
                }
            }
            if !stage_set.is_empty() {
                let req = advance_git::CommitRequest::new(
                    "runtime:l6",
                    "move memory into agent workspaces",
                    stage_set.into_iter().collect(),
                    advance_git::CommitType::L6,
                    "runtime:l6",
                );
                let _ = tokio::time::timeout(Duration::from_secs(30), queue.submit(req)).await;
            }
        }
        // rollback-memory (PRD §11.6): (a) the cursor store persists `_knowledge_cursor.yaml`
        // beside each agent's knowledge.jsonl (the home's, shared with the L6 runs); (b) the git
        // half reads the agent's memory folder as history held it, through `GitMemoryRestore`
        // over the real MODULE-003 `DefaultWorkspaceRollback`, and commits what the rollback
        // wrote (the store writes knowledge.jsonl itself, under its lock; see
        // `cap_memory::MemoryGitRestore`).
        let git_restore: Option<Arc<dyn MemoryGitRestore>> =
            match advance_git::DefaultWorkspaceRollback::with_event_bus(
                workspace.to_path_buf(),
                event_bus_dyn.clone(),
            ) {
                // Adversarial-round F2 fix (2026-06-13): `with_event_bus`
                // only canonicalizes — it never opens the repo — so the
                // previous probe wired the git half on NON-repo workspaces
                // too, turning every rollback-memory call into a destructive
                // mutate-then-error (store half lands, git half fails, cursor
                // never reset, no event). Probe with `verify_repo()` (one
                // real repo open) and degrade to None on a non-repo
                // workspace — no history exists there, so skipping the git
                // half IS the correct semantics (the
                // `DefaultGitCommitQueue::spawn` open-probe precedent above).
                Ok(rb) => match rb.verify_repo() {
                    Ok(()) => Some(Arc::new(
                        GitMemoryRestore::new(
                            Arc::new(rb),
                            workspace.to_path_buf(),
                            git_queue_owner
                                .clone()
                                .map(|queue| queue as Arc<dyn GitCommitQueue>),
                        )
                        .with_log(log.clone()),
                    )),
                    Err(e) => {
                        log.err(
                            log_keys::ROLLBACK_MEMORY_NOT_REPO,
                            format!(
                                "advance: rollback-memory git half not wired (workspace is not a git repository): {e:?}"
                            ),
                        );
                        None
                    }
                },
                Err(e) => {
                    log.err(
                        log_keys::ROLLBACK_MEMORY_UNAVAILABLE,
                        format!(
                            "advance: rollback-memory git half not wired (workspace rollback unavailable): {e:?}"
                        ),
                    );
                    None
                }
            };
        // MODULE-005-AC-29 producer-boundary guard (CONTRACT-214): wire the M005-owned
        // `WorkspaceFileResidentPolicy` over the CLI workspace root so live `remember()`
        // rejects whole-file byte copies (≥512 B) — `knowledge.jsonl` stores only
        // non-file-owned insights (REQ-210/211). Best-effort heuristic (fails open under
        // scan-budget exhaustion); the other 4 memory handlers are unaffected.
        let producer_boundary_policy: Arc<dyn advance_shared_types::traits::RememberContentPolicy> =
            Arc::new(WorkspaceFileResidentPolicy::rooted(workspace.to_path_buf()));
        let direct_memory = register_agent_memory_with_rollback(
            &*registry,
            store.clone(),
            event_bus_dyn.clone(),
            match l6_home.as_ref() {
                Some(home) => Arc::clone(&home.cursors),
                None => Arc::new(match store.layout() {
                    Some(layout) => L6CursorStore::with_layout(layout),
                    None => L6CursorStore::with_root(workspace.join(".agent/memory")),
                }),
            },
            cap_memory::RollbackPorts {
                git: git_restore,
                // rollback-memory stops the agent's L6 run before it restores.
                l6: l6_home
                    .as_ref()
                    .map(|home| Arc::clone(&home.runs) as Arc<dyn cap_memory::L6RunControl>),
            },
            Some(producer_boundary_policy),
        );
        crate::callables::register_memory_callables(&*builder.callable_registry(), &direct_memory);
    }

    // 5e — cap-grant agent-grant WIT host fns. The global default resolver
    // chain mirrors the documented "supervised" preset
    // (`PresetRegistry::with_builtins`); it is constructed but not exercised at
    // BS-1 (no agent runs). The bundle's GrantStore is the one already built by
    // `register_cap_grant`.
    // m013-intake (AC-24): declared before the block so the WiringHandles
    // construction (below) can surface it; `None` when `grant` is not declared.
    let mut grant_approval_intake: Option<Arc<GrantApprovalIntake>> = None;
    if declares_grant {
        // Hoist ONE validator + ONE preset registry Arc, shared by the intake,
        // the resolver chain, and the agent-grant bundle.
        let validator: Arc<dyn SubsetValidator> = Arc::new(SubsetValidatorImpl::new());
        let presets = Arc::new(PresetRegistry::with_builtins());
        // Installed packs' presets join the built-ins (and leave on uninstall).
        pack_runtime.attach_presets(Arc::clone(&presets));
        // Build the operator approval intake (CONTRACT-123) and inject it as the
        // Channel resolver's approval port (replacing the fail-closed default) —
        // a parked `grant-decision::pending` routes THROUGH it and the CONTRACT-120
        // retry observes the operator's approve/deny/narrow.
        let intake = build_grant_approval_intake(
            cap_grant.store.clone(),
            validator.clone(),
            presets.clone(),
            event_bus_dyn.clone(),
        );
        let resolver_chain = Arc::new(build_grant_resolver_chain(
            validator.clone(),
            Arc::new(run_manager.budget()),
            Some(intake.clone() as Arc<dyn ChannelApprovalPort>),
        ));
        register_agent_grant(
            &*registry,
            AgentGrantBundle {
                store: cap_grant.store.clone(),
                validator,
                presets,
                resolver_chain,
                event_bus: event_bus_dyn.clone(),
            },
        );
        #[cfg(feature = "test-support")]
        if let Some(p) = probe.as_ref() {
            p.set_grant_approval_intake(&intake);
        }
        grant_approval_intake = Some(intake);
    }

    // 5f — cap-llm. Real gateway + cap-http security chain + REAL per-session
    // budget (Phase-3 kickoff). The reqwest executor is live (BS-3).
    //
    // Backbone Step 2 (2026-06-07): capture an Arc clone of the gateway so the
    // composition root (start.rs) can build the `PublishingContextAssembler`
    // against the SAME gateway the `AgentLlmGenerateHandler` reads (the per-agent
    // assembled-context store is shared across all Arc<LlmGateway> clones). `None`
    // when llm is not declared (no seam, no assembler — the loop keeps the
    // MinimalContextAssembler default).
    let mut llm_gateway: Option<Arc<LlmGateway>> = None;
    let mut callable_dispatcher: Option<Arc<crate::callables::CallableDispatcher>> = None;
    let mut llm_delta_hub_opt: Option<Arc<advance_client_api::deltas::LlmDeltaHub>> = None;
    let mut llm_stream_reaper: Option<Arc<cap_llm::AgentStreamReaper>> = None;
    // Stage-C MAINLINE harvest pass-3 (2026-06-19): the REAL Step-3 VLM description
    // extractor, built alongside the gateway (shares its chain + config). `None` when
    // llm is not declared → no Step-3 description indexing.
    let mut vlm_extractor: Option<Arc<dyn VlmExtractor>> = None;
    // Sign in with ChatGPT: ONE sign-in object, shared by the gateway (the credential source of
    // `auth-source: chatgpt-oauth` entries) and the provider admin (the sign-in routes), so a
    // completed sign-in, a renewal and a sign-out are serialized against each other. `None`
    // when llm is not declared (no live store, no gateway).
    let mut chatgpt_sign_in: Option<Arc<advance_home::ChatGptSignIn>> = None;
    let mut inference_claimed: BTreeSet<String> = BTreeSet::new();
    let mut inference_marks_claimable = false;
    extensions.install_contexts(CxParts {
        config: Arc::downgrade(&builder.config_watcher()),
        event_bus: Arc::downgrade(&event_bus_dyn),
        run_manager: Arc::downgrade(&run_manager),
        grant_check: Arc::downgrade(&cap_grant.grant_check),
        secret_store: extension_secret_store.as_ref().map(Arc::downgrade),
        leak_detector: Arc::clone(&public_leak_detector),
    });
    // Shared process-global `RepetitionGuard` across `LlmGateway` (`record_output`),
    // `CallableDispatcher` (`record_tool_call` on all Layer-3 / native / MCP / WASM
    // callables even when `tools` capability is absent), and `cap-tools` (`tool-invoke`).
    // Each Root and Child/Sub `ContextAssemblerImpl` registers its own `WarningQueue`
    // into this guard via `register_agent_assembler`.
    let repetition_guard_handle: Option<Arc<RepetitionGuard>> = (declares_llm || declares_tools)
        .then(|| {
            Arc::new(
                run_manager
                    .build_repetition_guard_from_config(&RepetitionGuardConfig::default())
                    .with_prompt_injection_helpers(Arc::new(
                        DefaultPromptInjectionHelpers::default(),
                    )),
            )
        });
    if declares_llm {
        // CONTRACT-244 D2(b): extension inference contributions — before the VLM
        // extractor (it shares the catalog) and the gateway (claimed ports go in
        // before the not-wired defaults).
        let llm_boot = builder.config_watcher().current();
        let outcome = crate::inference::run_inference_phase(
            &extensions,
            Arc::clone(&llm_boot),
            &log,
            &mut started.extension_holds,
        );
        let crate::inference::InferenceOutcome {
            claims,
            mesh_dispatch,
            catalog,
            snapshot,
            claimed,
            marks_claimable,
        } = match outcome {
            Ok(o) => o,
            // Holds are already in `started` (released by the teardown, step 4);
            // every recorded port / dispatch was dropped inside the phase, each
            // contained by its adapter's Drop.
            Err(error) => {
                return Err(WiringFailure {
                    error: WiringError::Compose(error),
                    partial: started,
                })
            }
        };
        inference_claimed = claimed;
        inference_marks_claimable = marks_claimable;
        let gateway_inference = GatewayInference {
            claims,
            mesh_dispatch,
            catalog,
            snapshot,
            processes,
        };
        let shared_catalog = Arc::clone(&gateway_inference.catalog);
        let store = secret_store
            .as_ref()
            .expect("needs_key ⇒ Some when llm declared")
            .clone();
        // Its egress chain is its own, never the LLM chain below: the same live store and
        // the same kinds of SSRF guard, rate limiter and executor (tunables sourced live off
        // the config provider), and no content scan of the credential traffic it carries.
        if oauth_callback {
            let sign_in = {
                let (_, sign_in_ssrf, sign_in_rate) =
                    crate::channels_boot::live_security_components(Some(
                        builder.config_watcher() as Arc<dyn RuntimeConfigProvider>
                    ));
                let sign_in_executor = crate::channels_boot::live_executor(Some(
                    builder.config_watcher() as Arc<dyn RuntimeConfigProvider>,
                ));
                let sign_in_chain = advance_home::sign_in_egress::sign_in_egress_chain(
                    store.clone(),
                    sign_in_ssrf,
                    sign_in_rate,
                    sign_in_executor,
                )
                // Host-only redacted http.*/security.*/secret.injected events, as on the LLM chain.
                .with_event_bus(event_bus_dyn.clone());
                Arc::new(advance_home::ChatGptSignIn::new(
                    workspace.to_path_buf(),
                    store.clone(),
                    Arc::new(sign_in_chain),
                    CHATGPT_SIGN_IN_APP_NAME,
                    advance_home::ChatGptSignInConfig::default(),
                ))
            };
            chatgpt_sign_in = Some(Arc::clone(&sign_in));
            started.chatgpt_sign_in = Some(Arc::clone(&sign_in));
            probe_record!(probe, |record| record.chatgpt_sign_in =
                Some(Arc::downgrade(&sign_in)));
        }
        // Wave-16 Lane-4 (MODULE-012 AC-17): build the leak/SSRF/rate components
        // with their `security.*` tunables sourced LIVE off the config provider, so
        // a hot-reload takes effect on this LLM-egress chain without restart.
        let (llm_leak, llm_ssrf, llm_rate) = crate::channels_boot::live_security_components(Some(
            builder.config_watcher() as Arc<dyn RuntimeConfigProvider>,
        ));
        // S4: keep a clone of the SAME leak-detector instance for the gateway's
        // decoded layer (single scan authority across wire + decoded scans).
        let llm_leak_gateway: Arc<dyn LeakDetector> = llm_leak.clone();
        // S4: ONE concrete reqwest executor, coerced to both the buffered
        // `HttpExecutor` and the streaming `HttpStreamExecutor` (the comment below
        // claimed this; before 2026-07-29 two separate instances were built).
        let llm_executor = crate::channels_boot::live_executor(Some(
            builder.config_watcher() as Arc<dyn RuntimeConfigProvider>
        ));
        let llm_ssrf: Arc<dyn advance_shared_types::security_validator::SsrfGuard> = llm_ssrf;
        let llm_buffered_executor: Arc<dyn HttpExecutor> = llm_executor.clone();
        // Test seam: deterministic DNS and the external peer of the buffered path; the rest
        // of the chain is unchanged.
        #[cfg(feature = "test-support")]
        let (llm_ssrf, llm_buffered_executor) = match llm_security_override {
            Some(seam) => (seam.ssrf, seam.executor),
            None => (llm_ssrf, llm_buffered_executor),
        };
        let chain = Arc::new(
            DefaultHttpSecurityChain::new(
                store,
                llm_leak,
                llm_ssrf,
                llm_rate,
                // Slice BS-3 (2026-06-03): real reqwest executor (cap-http "Slice E"
                // shipped it). Dormant until an agent calls agent-llm/generate; a real
                // LLM provider endpoint (https public host) passes the chain's SSRF
                // guard. Replaces the fail-closed NotWiredHttpExecutor.
                // AC-17: connect-time DNS timeout sourced live (matches the chain's
                // SSRF guard), so `security.ssrf.dns_timeout_ms` hot-reload applies here too.
                llm_buffered_executor,
            )
            // Phase-3 kickoff: emit http.*/security.*/secret.injected on the live
            // LLM egress (host-only redacted payloads — MODULE-019-AC-22).
            .with_event_bus(event_bus_dyn.clone())
            // S4: enable the streaming executor on the chain — the SAME concrete
            // reqwest executor, coerced to `HttpStreamExecutor`. This makes
            // `execute_streaming` available for the live path.
            .with_stream_executor(llm_executor),
        );
        // Stage-C MAINLINE harvest pass-3 (2026-06-19): build the REAL VLM extractor
        // BEFORE `chain` is moved into `LlmGateway::new` — it shares the SAME
        // `HttpSecurityChain` + `RuntimeConfigProvider`, so the VLM egress posture is
        // identical to the gateway's (one security chain, one config). Threaded into
        // `build_live_post_processor`, which installs the `VlmDescriptionIndexer` into
        // the live post-processor Step-3. One catalog is shared with the gateway
        // (CONTRACT-244 D2(b)): empty until an extension contributes profiles.
        let vlm_concrete = LlmGatewayVlm::new(
            builder.config_watcher(),
            chain.clone(),
            event_bus_dyn.clone(),
            root_uid.clone(),
        )
        .with_shared_catalog(Arc::clone(&shared_catalog));
        #[cfg(feature = "test-support")]
        if let Some(p) = probe.as_ref() {
            p.set_vlm_catalog(Arc::downgrade(&vlm_concrete.catalog()));
        }
        let vlm_concrete = Arc::new(vlm_concrete);
        let vlm: Arc<dyn VlmExtractor> = Arc::clone(&vlm_concrete) as Arc<dyn VlmExtractor>;
        vlm_extractor = Some(vlm);
        // S4 final (2026-07-29, dev-task-s4-final): live streaming re-wired via
        // `install_live_streaming` below — the chain (with its stream executor
        // above) is coerced to HttpStreamingChain and the decoded layer receives
        // the SAME detector instance as the chain (single scan authority; plan §1).
        // Wired ⇒ the WIT stream path is live ONLY (no buffered fallback).
        let stream_chain: Arc<dyn HttpStreamingChain> = chain.clone();
        let stream_detector: Arc<dyn LeakDetector> = llm_leak_gateway.clone();
        // Tee T2 production wiring (step 1 of 2): construct the shared LlmDeltaHub
        // BEFORE the gateway, so the gateway's delta_sink and the ClientApi's hub
        // slot share the SAME Arc. The hub is the CONTRACT-234 Provider (MODULE-020);
        // the gateway is the Consumer/caller that publishes frames into it.
        let llm_delta_hub: Arc<advance_client_api::deltas::LlmDeltaHub> = {
            let det: Arc<dyn advance_shared_types::traits::LeakDetector> =
                Arc::clone(&public_leak_detector);
            let hold: Arc<dyn Fn(&[u8], usize) -> Result<usize, ()> + Send + Sync> =
                Arc::new(|buf: &[u8], max_canonical: usize| {
                    cap_http::canonical_facade::decoded_hold_split(buf, max_canonical)
                });
            let clock: Arc<dyn advance_client_api::Clock> =
                Arc::new(advance_client_api::SystemClock);
            let observer: Arc<dyn Fn(advance_client_api::deltas::HubEvent) + Send + Sync> =
                Arc::new(|event| {
                    let _ = event; // observer: production would wire tracing here
                });
            // The wire layer's EOF rule, for the end of a stream whose `Terminal` is complete
            // (MODULE-020-T24-h): the tail held back as a possible secret's start is released
            // unless the region holds a completed match.
            let sweep: advance_client_api::DeltaCompletedMatchSweep =
                Arc::new(|buf: &[u8], max_canonical: usize| {
                    cap_http::canonical_facade::decoded_region_has_completed_match(
                        buf,
                        max_canonical,
                    )
                });
            // A redaction's input is judged by whether its end could still grow into a secret
            // (MODULE-020): the hold split holds the redacted match itself.
            let grows: advance_client_api::DeltaEndCanGrow =
                Arc::new(|buf: &[u8], max_canonical: usize| {
                    cap_http::canonical_facade::decoded_end_can_grow(buf, max_canonical)
                });
            Arc::new(
                advance_client_api::deltas::LlmDeltaHub::new(
                    Some(det),
                    Some(hold),
                    clock,
                    Some(observer),
                )
                .with_completed_match_sweep(sweep)
                .with_end_can_grow(grows),
            )
        };
        llm_delta_hub_opt = Some(Arc::clone(&llm_delta_hub));
        #[cfg(feature = "test-support")]
        if let Some(p) = probe.as_ref() {
            p.set_llm_delta_hub(&llm_delta_hub);
        }

        // THE single production path to a gateway: `build_llm_gateway_with`
        // installs the live streaming path internally, so the composition-root
        // witness in `crates/cli/tests/s4_live_streaming_composition.rs` (via the
        // public `build_llm_gateway` shim) covers THIS code — deleting the install
        // inside it fails that test, and deleting this call fails to compile.
        let gateway_rep_guard: Arc<dyn RepetitionGuardCheck> = repetition_guard_handle
            .as_ref()
            .map(|g| Arc::clone(g) as Arc<dyn RepetitionGuardCheck>)
            .unwrap_or_else(|| Arc::new(NotWiredRepetitionGuard));
        let gateway = build_llm_gateway_with(
            builder.config_watcher(),
            chain,
            stream_chain,
            stream_detector,
            // Phase-3 kickoff: the REAL per-session budget, sharing the manager's
            // RunStore + the EventBus CostTracker. Replaces NotWiredRunBudget so
            // the run_id-gated preflight actually enforces (MODULE-009-AC-19).
            Arc::new(run_manager.budget()),
            event_bus_dyn.clone(),
            gateway_rep_guard,
            root_uid.clone(),
            // Tee T2 (step 2 of 2): announcer records Begin keys; inner hub is
            // the ClientApi slot (typed LlmDeltaHub, not the wrapper).
            Arc::new(crate::reply::StreamKeyAnnouncer::new(
                Arc::clone(&llm_delta_hub) as Arc<dyn advance_shared_types::traits::LlmDeltaSink>,
                Arc::clone(&reply_registry),
            )) as Arc<dyn advance_shared_types::traits::LlmDeltaSink>,
            // Lane agent-llm-policy: the per-agent `llm:` block source over the SAME tree the
            // spawn / agents-family paths use (Step 2b), root-only when no tree exists.
            Some(
                Arc::new(crate::agent_llm_policy::WorkspaceAgentLlmPolicy::new(
                    agent_tree.clone(),
                    root_uid.as_str(),
                    workspace.to_path_buf(),
                    event_bus_dyn.clone(),
                )) as Arc<dyn cap_llm::AgentLlmPolicySource>,
            ),
            // The SAME sign-in object the provider admin drives below (absent when
            // `oauth_callback` is off: credential source stays unwired).
            chatgpt_sign_in
                .as_ref()
                .map(|sign_in| Arc::clone(sign_in) as Arc<dyn cap_llm::ProviderCredentialSource>),
            gateway_inference,
        );
        gateway.set_failure_class_note(
            Arc::clone(&reply_registry) as Arc<dyn cap_llm::FailureClassNote>
        );
        // Hold an Arc clone for the composition root before registration
        // moves one into the host-fn handlers (all clones share the one gateway,
        // so its per-agent assembled-context store is the same on both sides).
        llm_gateway = Some(gateway.clone());
        // From here on the model-facing `read` sizes its page by this gateway's chat model,
        // VLM media descriptions resolve only the agent's own chat route, and the shared
        // memory store gates handed-over knowledge on the live route's privacy.
        let _ = read_page_gateway.set(Arc::downgrade(&gateway));
        vlm_concrete.attach_gateway(&gateway);
        if let Some(mem) = &memory_store {
            let gw_weak = Arc::downgrade(&gateway);
            mem.set_handed_over_gate(Arc::new(move |agent_id: &str| {
                gw_weak
                    .upgrade()
                    .is_some_and(|gw| gw.handed_over_knowledge_allowed(agent_id))
            }));
        }
        {
            let mut fallback = Vec::new();
            for name in [
                "llm",
                "fs",
                "memory",
                "tools",
                "mcp",
                "genui",
                "skills",
                "grant",
                "web",
                "secrets",
                "messaging",
                "lifecycle",
            ] {
                if declares(name) {
                    fallback.push(name.to_string());
                }
            }
            if builder.config().genui.enabled && !fallback.iter().any(|c| c == "genui") {
                fallback.push("genui".into());
            }
            // ADR 2026-10-28 D1: `browser` / `screen` are Layer-3-only (no CapRequest,
            // so never in the tree's capability list); when the home declares them the
            // catalog lists their callables for every agent and the grant decides.
            let layer3: Vec<String> = crate::agent_config::LAYER3_CAPABILITIES
                .iter()
                .filter(|cap| declares(cap))
                .map(|cap| (*cap).to_string())
                .collect();
            let tree_caps: Arc<dyn crate::callables::AgentCapsLookup> = Arc::new(
                crate::callables::TreeCapsLookup::new(agent_tree_snapshot.clone(), fallback),
            );
            let caps_lookup: Arc<dyn crate::callables::AgentCapsLookup> = if layer3.is_empty() {
                tree_caps
            } else {
                Arc::new(crate::callables::HomeLayer3Caps::new(tree_caps, layer3))
            };
            let caps_lookup: Arc<dyn crate::callables::AgentCapsLookup> =
                match live_contractors.as_ref() {
                    Some(live) => Arc::new(
                        crate::client_api_contractors::LiveContractorsCapsLookup::new(
                            caps_lookup,
                            Arc::clone(live),
                        ),
                    ),
                    None => caps_lookup,
                };
            let dispatcher_rep_guard: Arc<dyn RepetitionGuardCheck> = repetition_guard_handle
                .as_ref()
                .map(|g| Arc::clone(g) as Arc<dyn RepetitionGuardCheck>)
                .unwrap_or_else(|| Arc::new(NotWiredRepetitionGuard));
            let dispatcher = Arc::new(crate::callables::CallableDispatcher::new(
                builder.callable_registry(),
                caps_lookup,
                cap_grant.grant_check.clone(),
                builder.circuit_breaker_bus(),
                dispatcher_rep_guard,
                event_bus_dyn.clone(),
            ));
            if let Some(live) = live_contractors.as_ref() {
                dispatcher.bind_live_contractors(Arc::clone(live));
            }
            crate::callables::register_agent_callables(&*registry, Arc::clone(&dispatcher));
            gateway.set_callable_catalog(
                Arc::clone(&dispatcher) as Arc<dyn cap_llm::CallableCatalogPort>
            );
            dispatcher.bind_gateway(gateway.clone());
            callable_dispatcher = Some(dispatcher);
        }
        probe_record!(probe, |record| record.llm_gateway =
            Some(Arc::downgrade(&gateway)));
        gateway
            .set_turn_cancel_port(Arc::clone(&turn_control)
                as Arc<dyn advance_shared_types::turn_cancel::TurnCancelPort>);
        #[cfg(feature = "test-support")]
        if let Some(p) = probe.as_ref() {
            p.set_gateway_catalog(Arc::downgrade(&gateway.catalog()));
        }
        // Tee slice T3: RETAIN the reap handle — the composition root drives
        // turn-end reap through it on both observer paths.
        llm_stream_reaper = Some(register_agent_llm_with_turn_cost(
            &*registry,
            gateway,
            progress_lifecycle
                .as_ref()
                .map(|activation| activation.cost_attribution.clone()),
        ));
        started.llm_stream_reaper = llm_stream_reaper.clone();
    }

    // MODULE-001 §1.4.7 (c): extension host functions — after the gateway, before
    // the host is built, on the same registry Arc the injector reads.
    if !extensions.is_empty() {
        if let Err(error) =
            crate::extension::host_functions::run_host_functions(&extensions, &*registry, &log)
        {
            return Err(WiringFailure {
                error: WiringError::Compose(error),
                partial: started,
            });
        }
    }

    // Step 6 — finalize. On failure, everything started so far (the EventBus, the
    // cap-grant sweeper, the per-child manager, the git commit queue, the sign-in
    // object, the stream reaper) is handed back with the error and stopped in
    // order; this function's own references are released first.
    let host = match builder.build(cap_grant.grant_check.clone()) {
        Ok(h) => h,
        Err(e) => {
            drop(run_manager);
            drop(perchild_manager);
            drop(auto_loop_driver);
            drop(llm_gateway);
            drop(vlm_extractor);
            drop(grant_approval_intake);
            drop(cap_grant);
            drop(registry);
            drop(git_queue_handle);
            drop(skill_turn_runtime_handle);
            drop(await_manager_handle);
            drop(progress_lifecycle);
            drop(channel_runtime);
            drop(reply_registry);
            return Err(WiringFailure {
                error: CliWiringError::Bootstrap(e).into(),
                partial: started,
            });
        }
    };

    probe_record!(probe, |record| record.component_runtime =
        Some(Arc::downgrade(&host.component_runtime())));
    probe_record!(probe, |record| record.capability_injector =
        Some(Arc::downgrade(&host.capability_injector())));
    #[cfg(feature = "test-support")]
    if let Some(p) = probe.as_ref() {
        p.set_host_registry(&host.host_registry());
    }

    // Installed packs: meta-schema extensions + presets now; their skill tools join once the
    // tool registry exists (step 7). Conflicts are logged and skipped, never fatal.
    let _ = pack_runtime.apply().await;
    // Installs / uninstalls made by ANOTHER process (`advance pack install` from a shell while
    // the daemon runs) reach the runtime through the packs dir's `.meta.yaml` index. The task
    // holds a weak reference; its owner stops it at shutdown.
    started.packs_watcher = hot_reload
        .then(|| pack_runtime.spawn_packs_watcher(crate::pack_runtime::PACKS_POLL_INTERVAL));
    probe_record!(probe, |record| record.packs_poll =
        Some(started.packs_watcher.is_some()));

    // Step 7 — cap-tools, POST-build. The `LazyToolRegistry` engine handle only
    // exists once `ComponentRuntime` is built. `host.host_registry()` is the
    // SAME Arc the CapabilityInjector wraps (Arc identity preserved across
    // `build()`, T73); `inject()` reads it lazily, so this post-build
    // registration is visible at L0.
    // Wave-12 (SYS-AC-122): exposed so the composition root can LATE-BIND the
    // per-agent `ContextAssembler` into the guard (the Tier-3 inject sink). `None`
    // when the agent declares no `tools` cap (nothing to late-bind).
    let mut tool_registry_handle: Option<Arc<dyn ToolRegistry>> = None;
    let mut lazy_tools_concrete: Option<Arc<LazyToolRegistry>> = None;
    let mut web_grant_handle: Option<Arc<dyn GrantCheck>> = None;
    if declares_tools {
        let tools_cfg = LazyRegistryConfig::from(&host.config().tools);
        let engine = host.component_runtime().tool_engine_handle();
        // Wave-14 (SYS-AC-080): bind the engine-bearing registry as the CONCRETE
        // `Arc<LazyToolRegistry>` so the L2 skill-tool bridge can `register_binary`
        // skill-bundled `tool.wasm` sidecars BEFORE we coerce to the trait object
        // and register the `tool-invoke` host-fn over it.
        let tools_concrete: Arc<LazyToolRegistry> =
            Arc::new(LazyToolRegistry::new_with_engine(tools_cfg, engine));
        lazy_tools_concrete = Some(Arc::clone(&tools_concrete));
        tools_concrete
            .set_turn_cancel_port(Arc::clone(&turn_control)
                as Arc<dyn advance_shared_types::turn_cancel::TurnCancelPort>);
        probe_record!(probe, |record| record.lazy_tool_registry =
            Some(Arc::downgrade(&tools_concrete)));
        // Wave-14 (SYS-AC-080) — L2 skill→tool-registry bridge. Populate the
        // registry from each materialized skill's `tool.wasm` sidecar under the
        // PRD §12.4.4 canonical id `skill::{name}`. Only when this agent ALSO has a
        // skills root (`skills_root`, computed in block 5c on `declares_skills`); a
        // tools-but-no-skills agent leaves the registry empty (no skill tools).
        // `register_binary` is lazy (validate/describe deferred to first invoke), so
        // a malformed sidecar never blocks boot.
        if let Some(root) = skills_root.as_deref() {
            let _registered = register_skill_tools(&tools_concrete, root).await;
        }
        // Installed packs' skill tools (`skill::<name>`), registered BEFORE the `data` store is
        // built so its schema operations find them; a workspace skill of the same name wins.
        pack_runtime.attach_tools(Arc::clone(&tools_concrete));
        let _ = pack_runtime.apply().await;
        // Entity-data lane E1: the `data` host tool — registered BEFORE `start.rs` snapshots
        // `ToolRegistry::list()` into the context assembler's tool inventory, so the model sees
        // it. Needs the fs primitives (a `tools`-but-no-`fs` agent has no workspace to index).
        if let Some(parts) = data_fs_parts.take() {
            let entity_index: Arc<dyn advance_shared_types::entity::EntityIndex> = Arc::new(
                advance_database::SqliteEntityIndex::new(host.sqlite_index_handle()),
            );
            // The reducer must not keep the registry alive: the registry holds the `data`
            // tool, which holds the store, which holds the reducer.
            let reducer = crate::data_wiring::registry_bound_reducer(&tools_concrete);
            let home_tz_for_data = Arc::new(crate::timezone::HomeTimezoneResolver::new(Some(
                workspace.to_path_buf(),
            )))
            .into_source();
            let replies_for_data = Arc::clone(&reply_registry);
            let data_tz_source: cap_data::TimezoneSource = Arc::new(move |agent_id: &str| {
                replies_for_data
                    .active_turn_timezone(agent_id)
                    .unwrap_or_else(|| home_tz_for_data())
            });
            let store = crate::data_wiring::build_data_store_with_timezone(
                parts,
                Arc::clone(&entity_index),
                event_bus_dyn.clone(),
                reducer,
                root_uid.as_str(),
                Some(data_tz_source),
            )
            .await;
            // A later schema change (pack install / uninstall) re-projects the workspace's
            // Markdown files into the SAME index, so existing records gain / lose aspects.
            pack_runtime.attach_entity_reindex(
                workspace.to_path_buf(),
                root_uid.as_str().to_string(),
                entity_index,
            );
            // Lane E3: the Client API's schema + entities families serve the SAME store.
            data_store_for_api = Some(Arc::clone(&store));
            if let Err(e) = crate::data_wiring::register_data_tool_with_log(
                &tools_concrete,
                store,
                cap_grant.grant_check.clone(),
                &log,
            )
            .await
            {
                log.err(
                    log_keys::DATA_TOOL_NOT_REGISTERED,
                    format!("advance: WARN data tool not registered: {e}"),
                );
            }
        }
        // MODULE-001 §1.4.7 (c): extension native tools — after the OSS tools
        // (skills, pack skill tools, data) and before try_spawn_agent_loop snapshots
        // the inventory. (The boot-time pack tool-exposure reconciliation the spec
        // places after them was retired with pack resource capabilities.)
        if !extensions.is_empty() {
            if let Err(error) =
                crate::extension::tools::run_tools(&extensions, &tools_concrete, &log).await
            {
                return Err(WiringFailure {
                    error: WiringError::Compose(error),
                    partial: started,
                });
            }
        }
        let host_slots = Arc::new(HostToolRegistry::new());
        let web_family_active = declares_web && web_cfg_snapshot.mode != WebRunMode::Offline;
        let dispatcher = if web_family_active {
            for info in agent_tool_infos() {
                host_slots.register(info).await;
            }
            let family_cfg = WebFamilyConfig {
                mode: web_cfg_snapshot.mode,
                provider_id: web_cfg_snapshot.provider.clone(),
                provider_allowlist: web_cfg_snapshot.provider_allowlist.clone(),
                pinned_hosts: web_cfg_snapshot.pinned_hosts.clone(),
                tenant: web_cfg_snapshot.tenant.clone(),
                principal: web_cfg_snapshot.principal.clone(),
                kb_index_cutoff: web_cfg_snapshot.kb_index_cutoff.clone(),
            };
            Some(Arc::new(WebFamilyDispatcher::from_parts(WebFamilyParts {
                chain: None,
                helpers: Some(Arc::new(DefaultPromptInjectionHelpers::default())),
                web: family_cfg,
                tools: host.config().tools.clone(),
                evidence_ids: Arc::clone(&evidence_ids),
                provider: Arc::new(FixtureProvider::default()),
            })))
        } else {
            None
        };
        let composite: Arc<dyn ToolRegistry> = Arc::new(CompositeToolRegistry {
            host: host_slots,
            wasm: Arc::clone(&tools_concrete),
        });
        let tools: Arc<dyn ToolRegistry> = composite;
        probe_record!(probe, |record| record.tool_registry =
            Some(Arc::downgrade(&tools)));
        // Wave-11 Lane C — feed the production tool-dispatch repetition guard
        // (closes the orphan `record_tool_call`). One process-global
        // `RepetitionGuard` from the canonical defaults (window 10 / threshold
        // 3 / warn-then-terminate / enabled), pre-wired with the SHARED
        // `event_bus_dyn` + the `RunManager` `AgentRunResolver`, so a runaway
        // identical-tool-call loop emits `run.repetition_detected` (run_id
        // resolved from the agent's live Run) and — on Terminate — fails the
        // call. Per-run `repetition_guard` overrides stay NotWired (mirrors the
        // cap-llm `record_output` path); see MODULE-008 §3.6.
        //
        // Wave-12 (SYS-AC-122 Tier-3 inject conjunct): ALSO wire
        // `PromptInjectionHelpers` here, and keep a CONCRETE `Arc<RepetitionGuard>`
        // so the composition root can `set_context_assembler(inner)` once the
        // per-agent assembler is built (it does not exist at Step 7). The SAME
        // Arc is registered into cap-tools (unsizing-coerced to
        // `Arc<dyn RepetitionGuardCheck>`) AND retained in `WiringHandles`. The
        // `ContextAssembler` stays unset (no inject) until that late-bind.
        let guard: Arc<RepetitionGuard> = Arc::clone(
            repetition_guard_handle
                .as_ref()
                .expect("declares_tools builds shared repetition_guard_handle"),
        );
        tool_registry_handle = Some(Arc::clone(&tools));
        if declares_web {
            let web_grant: Arc<dyn GrantCheck> = Arc::new(OfflineDenyingGrantCheck {
                inner: cap_grant.grant_check.clone(),
                offline: web_cfg_snapshot.mode == WebRunMode::Offline,
            });
            web_grant_handle = Some(Arc::clone(&web_grant));
            register_agent_tools_for_web(
                &*host.host_registry(),
                tools,
                event_bus_dyn.clone(),
                guard.clone(),
                web_grant,
                dispatcher.clone(),
            );
        } else {
            register_agent_tools_with_guard(
                &*host.host_registry(),
                tools,
                event_bus_dyn.clone(),
                guard.clone(),
            );
        }
        if let Some(disp) = callable_dispatcher.as_ref() {
            if let Some(reg) = tool_registry_handle.as_ref() {
                disp.bind_wasm(Arc::clone(reg));
            }
            if let Some(g) = repetition_guard_handle.as_ref() {
                disp.bind_repetition(g.clone());
            }
            if let (Some(web_d), Some(web_g)) = (dispatcher.as_ref(), web_grant_handle.as_ref()) {
                disp.bind_web(Arc::clone(web_d), Arc::clone(web_g));
            }
        }
    }

    // The MCP client, for a root that declares `mcp`: the `mcp-client` host functions
    // join the registry the injector reads at link time (post-build, like cap-tools),
    // each call decided by the caller's `mcp` grants. Infallible: see `mcp_wiring`.
    let mcp_runtime = mcp_servers.map(|servers| {
        crate::mcp_wiring::compose_mcp(crate::mcp_wiring::McpComposition {
            servers,
            config: &host.config().mcp,
            registry: &*host.host_registry(),
            grant_check: cap_grant.grant_check.clone(),
            grant_store: cap_grant.store.clone(),
            secret_store: secret_store.clone(),
            event_bus: event_bus_dyn.clone(),
            config_provider: host.config_watcher() as Arc<dyn RuntimeConfigProvider>,
            web_mode: web_cfg_snapshot.mode,
            runtime: tokio::runtime::Handle::current(),
            root_agent_id: root_uid.as_str(),
            plane: mcp_plane.clone(),
            log: log.clone(),
            process_policy: processes,
        })
    });
    started.mcp = mcp_runtime.clone();
    pack_runtime.attach_mcp_plane(mcp_plane);
    if let Some(runtime) = mcp_runtime.as_ref() {
        mcp_sink.bind_runtime(Arc::clone(runtime));
        pack_runtime.attach_mcp(Arc::clone(runtime));
        if let Some(disp) = callable_dispatcher.as_ref() {
            disp.bind_mcp(Arc::clone(runtime.client()), runtime.gate().clone());
        }
    }
    // A pack uninstalled while the daemon was down left its server files behind (the CLI
    // touches none): swept now that the runtime that would serve them is attached, before
    // its warm-up.
    let _ = pack_runtime.sweep_mcp_origins().await;

    // ADR 2026-10-28 D2: the UI families. The extensions' drivers (one per
    // surface) come after `tools`; the `browser__*` / `screen__*` callables are
    // registered for the declared surfaces whether or not a driver exists, so a
    // model learns a surface is off from a fixed refusal, not from silence.
    let declares_browser = declares(advance_shared_types::ui::BROWSER_CAPABILITY);
    let declares_screen = declares(advance_shared_types::ui::SCREEN_CAPABILITY);
    if declares_browser || declares_screen {
        let drivers = if extensions.is_empty() {
            cap_ui::UiDrivers::none()
        } else {
            match crate::extension::ui::run_ui_drivers(&extensions, &log) {
                Ok(drivers) => drivers,
                Err(error) => {
                    return Err(WiringFailure {
                        error: WiringError::Compose(error),
                        partial: started,
                    });
                }
            }
        };
        let deps = cap_ui::UiDeps {
            grant: Arc::clone(&cap_grant.grant_check) as Arc<dyn GrantCheck>,
            policy: Arc::new(cap_grant::UiPolicyReaderImpl::new(Arc::clone(
                &cap_grant.store,
            ))),
            leak: Arc::clone(&public_leak_detector),
            events: event_bus_dyn.clone(),
            ssrf: Some(Arc::new(DefaultSsrfGuard::new())),
            injection: Some(Arc::new(DefaultPromptInjectionHelpers::new())),
        };
        let family = cap_ui::register_ui_callables(
            &*host.callable_registry(),
            deps,
            drivers.clone(),
            cap_ui::UiSurfaces {
                browser: declares_browser,
                screen: declares_screen,
            },
        );
        log.out(
            log_keys::UI_CALLABLES,
            format!(
                "advance: ui callables registered: {} (browser driver: {}, screen driver: {})",
                family.specs().len(),
                if drivers.browser.is_some() {
                    "yes"
                } else {
                    "none"
                },
                if drivers.screen.is_some() {
                    "yes"
                } else {
                    "none"
                },
            ),
        );
        probe_record!(probe, |record| record.ui_callables = Some(family.names()));
    }

    // ADR 2026-11-22 (CONTRACT-252 / CONTRACT-253 / CONTRACT-254 / CONTRACT-255): out-of-tree
    // sandboxed contractors manager, Layer 3 `contractors__*` callables, and `/client/contractors/*`
    // family. Activated when the home declares `contractors` or runs under CONTRACT-252 loopback
    // secret admission (`along-runtime`), leaving plain `advance start` route tables untouched.
    let (contractors_manager_handle, contractors_provider): (
        Option<Arc<cap_contractors::ContractorsManager>>,
        Option<Arc<dyn advance_client_api::ContractorsProvider>>,
    ) = if contractors_surface_active {
        let default_contractor_root =
            crate::client_api_contractors::platform_contractors_directory(workspace, state_root);
        let real_user_home = if cfg!(feature = "test-support") {
            None
        } else {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from)
        };
        let git_dyn = git_queue_owner
            .as_ref()
            .map(|q| Arc::clone(q) as Arc<dyn advance_git::GitCommitQueue>);
        match cap_contractors::ContractorsManager::open(cap_contractors::ContractorsManagerConfig {
            vault_home: workspace.to_path_buf(),
            along_homes: vec![workspace.to_path_buf()],
            real_user_home,
            default_contractor_root,
            process_policy: processes,
            leak_detector: Arc::clone(&public_leak_detector),
            events: Some(event_bus_dyn.clone()),
            git_queue: git_dyn,
            maintainer: meta_maintainer.clone(),
            relay_override: None,
        }) {
            Ok(mgr) => {
                let _family = cap_contractors::register_contractors_callables(
                    &*host.callable_registry(),
                    cap_contractors::ContractorsCallableDeps {
                        manager: Arc::clone(&mgr),
                        grant: Arc::clone(&cap_grant.grant_check) as Arc<dyn GrantCheck>,
                        leak: Arc::clone(&public_leak_detector),
                        injection: Some(Arc::new(DefaultPromptInjectionHelpers::new())),
                    },
                );
                if let Some(live) = live_contractors.as_ref() {
                    live.bind_manager(Arc::clone(&mgr));
                }
                let adapter: Arc<dyn advance_client_api::ContractorsProvider> = Arc::new(
                    crate::client_api_contractors::ClientApiContractorsAdapter::with_live_activation(
                        Arc::clone(&mgr),
                        live_contractors.clone(),
                    ),
                );
                (Some(mgr), Some(adapter))
            }
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    // MODULE-001 §1.4.7 (a): extension client families — after tools, before
    // bind_runtime and the Client API bind factory.
    let client_api_config_base = advance_client_api::ClientApiConfig::default();
    let client_cursor_codec: Arc<dyn advance_client_api::ClientCursorCodec> =
        Arc::new(advance_client_api::AeadClientCursorCodec::new(
            Arc::new(advance_client_api::MemoryCursorKeyCustody::new_local()),
            Arc::new(advance_client_api::SystemCursorClock),
            Arc::new(advance_client_api::OsCursorEntropy),
            client_event_retention_days,
        ));
    let extension_families = match crate::extension_families::run_client_families(
        &extensions,
        &client_api_config_base,
        advance_client_api::families::ExtensionServiceParts {
            leak_detector: Arc::clone(&public_leak_detector),
            clock: extensions.clock(),
            cursor_codec: Arc::clone(&client_cursor_codec),
        },
        extensions.route_gate().clone(),
        contractors_provider,
        &log,
    ) {
        Ok(families) => families,
        Err(error) => {
            return Err(WiringFailure {
                error: WiringError::Compose(error),
                partial: started,
            });
        }
    };

    // Wave-23 seam (d): late-bind the post-`build()` runtime + injector into the
    // per-child manager (constructed pre-build when it was attached as the spawner's
    // observer) so a runtime spawn can load + serve the child.
    if let Some(mgr) = &perchild_manager {
        mgr.bind_runtime(host.component_runtime(), host.capability_injector());
    }

    // W24 seam (f): attach the per-agent circuit-breaker→mailbox-freeze subscriber
    // over the shared messaging store (breaker-open for a served child freezes its
    // mailbox → pauses ingress; close unfreezes). ONE subscriber covers all children.
    started.breaker_subscriber = messaging_store.as_ref().map(|store| {
        advance_messaging::BreakerSubscriber::spawn(host.circuit_breaker_bus(), store.clone())
    });

    // Orthogonal 4-axis Agent-owned Executions Engine (`CONTRACT-260` / `CONTRACT-261`).
    let native_services = Arc::new(crate::program_executor::NativeServiceRegistry::with_builtins());
    let native_catalog = Arc::new(crate::program_executor::RuntimeNativeCatalog::new(
        host.callable_registry(),
        Arc::clone(&native_services),
    ));
    let root_declared_cap_names: Vec<String> =
        crate::agent_config::active_capabilities_with(yaml, &effective)
            .into_iter()
            .map(|r| r.capability.as_str().to_owned())
            .collect();
    let execution_authority_gate =
        Arc::new(crate::program_executor::RuntimeExecutionAuthorityGate::new(
            root_uid.clone(),
            root_declared_cap_names,
            agent_tree.clone(),
            Arc::clone(&cap_grant.store),
        ));
    let execution_admission = Arc::new(
        advance_scheduler::execution_admission::ExecutionAdmissionEngine::new()
            .with_process_policy(processes)
            .with_native_catalog(native_catalog)
            .with_authority_gate(execution_authority_gate),
    );
    let workspace_lookup = Arc::new(crate::program_executor::TreeWorkspaceLookup::new(
        root_uid.clone(),
        root.handle.clone(),
        workspace.to_path_buf(),
        agent_tree.clone(),
    ));
    let behavior_dispatcher = Arc::new(crate::program_executor::RuntimeBehaviorDispatcher::new(
        Arc::clone(&workspace_lookup),
        root_colon.clone(),
        Arc::clone(&client_ingress_store),
        progress_lifecycle
            .as_ref()
            .map(|activation| activation.execution_ingress.clone()),
    ));
    behavior_dispatcher.bind_llm(llm_gateway.clone(), callable_dispatcher.clone());
    {
        let (iso_assembler_model, iso_llm_provider) =
            crate::child_context::resolve_assembler_model(&host.config().llm_providers);
        behavior_dispatcher.bind_context(Arc::new(
            crate::program_executor::IsolatedContextDeps::new(
                event_bus_dyn.clone(),
                agent_tree_snapshot.clone(),
                decomposition_store.clone(),
                memory_store.clone(),
                memory_root.clone(),
                Some(pack_runtime.clone()),
                tool_registry_handle.clone(),
                web_grant_handle.clone(),
                mcp_runtime.clone(),
                Arc::downgrade(&host.callable_registry()),
                Arc::clone(&cap_grant.store),
                repetition_guard_handle.clone(),
                env!("CARGO_PKG_VERSION").to_string(),
                iso_llm_provider,
                iso_assembler_model,
                host.config().context_loading.clone(),
                host.config().run_budget.clone(),
                host.config().secrets.dependencies.clone(),
                workspace.to_path_buf(),
            ),
        ));
    }
    let exec_secret_policy = build_secrets_dependency_policy(&host.config().secrets);
    let program_executor = Arc::new(crate::program_executor::ProgramExecutor::new(
        workspace.to_path_buf(),
        processes,
        Arc::clone(&native_services),
        Arc::clone(&cap_grant.store),
        secret_store.clone(),
        exec_secret_policy.clone(),
        Arc::clone(&public_leak_detector),
    ));
    program_executor.bind_callable_dispatcher(callable_dispatcher.clone());
    program_executor.bind_lazy_tools(lazy_tools_concrete);
    let webhook_router = Arc::new(
        crate::webhook_listener::WebhookRouter::new()
            .with_secret_store(secret_store.clone())
            .with_secret_policy(exec_secret_policy)
            .with_log(log.clone()),
    );
    let execution_reconciler = Arc::new(
        advance_scheduler::execution_reconciler::ExecutionReconciler::new(
            execution_admission,
            execution_store,
            workspace_lookup,
            Arc::clone(&trigger_bus),
            behavior_dispatcher,
            Arc::clone(&program_executor)
                as Arc<dyn advance_scheduler::execution_reconciler::OneShotProgramDispatcher>,
            program_executor
                as Arc<dyn advance_scheduler::execution_reconciler::PersistentProgramSupervisor>,
            tokio_util::sync::CancellationToken::new(),
        )
        .with_event_bus(event_bus_dyn.clone())
        .with_webhook_registrar(Arc::clone(&webhook_router)
            as Arc<dyn advance_scheduler::execution_reconciler::WebhookRouteRegistrar>)
        .with_sensitive_params_sink(Arc::clone(&sensitive_params_source)
            as Arc<dyn advance_scheduler::execution_reconciler::SensitiveParamsUpdateSink>)
        .with_execution_breaker_gate(Arc::new(RuntimeExecutionBreakerGate {
            bus: host.circuit_breaker_bus(),
        })),
    );
    started.execution_reconciler = Some(Arc::clone(&execution_reconciler));
    if let Err(err) = execution_reconciler.reconcile_boot().await {
        log.err(
            log_keys::READINESS_WALK_SKIPPED,
            format!("advance: WARN execution boot reconciliation skipped: {err}"),
        );
    }

    // Agents family (CONTRACT-190 agent CRUD): compose the production adapter over the SAME
    // tree + spawner the guest spawn path uses, and a terminate controller carrying the real
    // grant/run/mailbox/workspace cascades (+ the per-child serve-loop cascade when messaging
    // is wired). `None` when no tree exists (no fs/messaging/lifecycle declared) → the family
    // answers `module_unavailable`.
    let agent_admin: Option<Arc<crate::client_api_agents::AgentAdminAdapter>> =
        match (agent_tree.as_ref(), agent_spawner.as_ref()) {
            (Some(tree), Some(spawner)) => {
                let resolver: crate::client_api_agents::MailboxKeyResolver = {
                    let keys_tree = (**tree).clone();
                    Arc::new(move |bare: &str| {
                        crate::agent_config::mailbox_key_for(&keys_tree, bare)
                    })
                };
                let loop_cascade: Option<Arc<dyn cap_lifecycle::terminate::LoopCascade>> =
                    perchild_manager.as_ref().map(|mgr| {
                        Arc::new(crate::perchild_daemon::PerChildLoopCascade::new(
                            Arc::clone(mgr),
                        )) as Arc<dyn cap_lifecycle::terminate::LoopCascade>
                    });
                let flush_check: Option<crate::client_api_agents::MailboxFlushCheck> =
                    perchild_manager.as_ref().map(|mgr| {
                        let mgr = Arc::clone(mgr);
                        Arc::new(move |bare: &str, key: &str| mgr.may_flush(bare, key))
                            as crate::client_api_agents::MailboxFlushCheck
                    });
                let resolver_for_control = Arc::clone(&resolver);
                let exec_cascade = Arc::new(cap_lifecycle::ExecutionTerminateCascade::new(Arc::new(
                advance_scheduler::execution_reconciler::ExecutionReconcilerCascadeHandle::new(
                    Arc::clone(&execution_reconciler),
                ),
            )));
                let terminator: Arc<dyn cap_lifecycle::TerminateController> = Arc::new(
                    crate::client_api_agents::build_agent_terminate_controller_with_executions(
                        (**tree).clone(),
                        Arc::clone(&cap_grant.store),
                        Arc::clone(&client_ingress_store),
                        Arc::clone(&run_manager),
                        workspace.to_path_buf(),
                        resolver,
                        loop_cascade,
                        flush_check,
                        Some(exec_cascade),
                    ),
                );
                // Pack lane P2: bind the production `SchedulerWorkflowExecutor` over the live
                // 4-axis `ExecutionReconciler` and install the lifecycle terminate cascade so
                // workflow compensations tear down spawned children cleanly.
                if declares_lifecycle {
                    let home_tz_for_packs = Arc::new(crate::timezone::HomeTimezoneResolver::new(
                        Some(workspace.to_path_buf()),
                    ))
                    .into_source();
                    let executor = Arc::new(
                        crate::pack_production::SchedulerWorkflowExecutor::new(
                            Arc::clone(spawner),
                            Arc::clone(tree),
                            AgentId(root_uid.clone()),
                            Arc::clone(&execution_reconciler),
                            root_uid.as_str(),
                            pack_wiring.registry.clone()
                                as Arc<dyn advance_pack_manager::PackRegistry>,
                            pack_wiring.secret_store.clone()
                                as Arc<dyn advance_pack_manager::SecretStore>,
                            Arc::clone(&mcp_sink) as Arc<dyn crate::pack_bridges::McpEntrySink>,
                        )
                        .with_timezone_source(home_tz_for_packs),
                    );
                    let _ = executor.set_terminate_controller(Arc::clone(&terminator));
                    let _ = pack_wiring
                        .workflow_executor
                        .bind(executor as Arc<dyn advance_pack_manager::WorkflowExecutor>);
                }
                let adapter = Arc::new(
                    crate::client_api_agents::AgentAdminAdapter::new(
                        (**tree).clone(),
                        Arc::clone(spawner),
                        terminator,
                        // Pack lane P1: the same chained resolver, so
                        // `/client/agents/templates` lists installed pack templates too.
                        template_resolver.clone(),
                        AgentId(root_uid.clone()),
                        // Lane agent-llm-policy: `llm.provider` ids validate against the LIVE config
                        // (the builder is consumed by `build()` above; the host owns the watcher).
                        host.config_watcher() as Arc<dyn RuntimeConfigProvider>,
                    )
                    .with_effective_capabilities(effective.clone())
                    .with_execution_reconciler(Arc::clone(&execution_reconciler))
                    .with_runtime_control(
                        crate::client_api_agents::AgentRuntimeControlDeps {
                            turn_control: Arc::clone(&turn_control),
                            stream_reaper: llm_stream_reaper.clone(),
                            mailbox_store: Arc::clone(&client_ingress_store),
                            mailbox_resolver: resolver_for_control,
                            run_manager: Arc::clone(&run_manager),
                            grant_intake: grant_approval_intake.clone(),
                        },
                    ),
                );
                if declares("lifecycle") {
                    crate::callables::register_lifecycle_callables(
                        &*host.callable_registry(),
                        crate::callables::LifecycleCallableDeps {
                            admin: Arc::clone(&adapter),
                            perchild: perchild_manager.as_ref().map(Arc::downgrade),
                        },
                    );
                    crate::callables::register_execution_callables(
                        &*host.callable_registry(),
                        crate::callables::ExecutionCallableDeps {
                            reconciler: Arc::clone(&execution_reconciler),
                            root_agent_id: root_uid.clone(),
                            root_handle: root.handle.clone(),
                            agent_tree: agent_tree.clone(),
                        },
                    );
                }
                Some(adapter)
            }
            _ => None,
        };

    // Final production visibility step: bind only after every fallible runtime
    // capability has composed. An unavailable loopback socket degrades the
    // optional public surface without exposing an unbound/raw fallback.
    // CONTRACT-243: bind whenever EventBus is up, even if C218/projector/carriers
    // are None (fs+llm Landing homes and `advance init` without lifecycle).
    let agent_admin_for_api = agent_admin.clone();
    // Providers family (CONTRACT-190 LLM provider administration): the shared `llm-providers`
    // writer over THIS workspace, the daemon's live secret store, the config watcher (so a
    // write waits for its own applied reload) and the Landing first-open preflight port.
    // A delete is refused while any agent pins the provider through its `llm.provider`
    // The reference check walks the SAME tree + root the gateway's
    // policy source reads, so the two can never disagree about who pins what.
    // `auth-source: chatgpt-oauth` entries are served through the gateway's own sign-in object
    // (when llm is declared); without it such an entry cannot be created here.
    let provider_admin: Arc<crate::client_api_providers::WiredProviderAdmin> = {
        let (admin, stopper) = crate::provider_model_probes::compose_provider_admin(
            crate::provider_model_probes::ProviderAdminCompose {
                home: workspace.to_path_buf(),
                config: host.config_watcher() as Arc<dyn RuntimeConfigProvider>,
                store: secret_store.clone().or(provided_key_admin_store),
                preflight: Arc::new(advance_home::GeneratePathPreflight::default()),
                references: Arc::new(crate::agent_llm_policy::WorkspaceAgentLlmPolicy::new(
                    agent_tree.clone(),
                    root_uid.as_str(),
                    workspace.to_path_buf(),
                    event_bus_dyn.clone(),
                )),
                processes,
                hot_reload,
                chatgpt_sign_in: chatgpt_sign_in
                    .as_ref()
                    .map(|sign_in| Arc::clone(sign_in) as Arc<dyn advance_home::ChatGptSignInPort>),
                inference_marks_claimable,
                llm_gateway: llm_gateway.clone(),
                inference_claimed,
                event_bus: event_bus_dyn.clone(),
            },
        );
        started.claimed_preflight = stopper;
        Arc::new(admin)
    };
    let provider_admin_for_api = provider_admin.clone();
    let client_api_server = match (client_api_options, observability_read_api.as_ref()) {
        (
            ClientApiOptions::Loopback {
                port,
                write_discovery,
                admission,
            },
            Some(read),
        ) => {
            use crate::client_api_adapters::{
                no_intake_pending_list, BindTimeToolsProvider, Contract185EventAdapter,
                Contract219HistoryAdapter, NoIntakePendingGrants, UnboundHistoryAdapter,
            };
            let history_unavailable = |error: String| {
                log.err(
                    log_keys::CLIENT_API_HISTORY_UNAVAILABLE,
                    format!("advance: Client API history/events unavailable: {error}"),
                );
            };
            // ADR 2026-10-03 D4: CONTRACT-219 composes the BOUND history adapter
            // (`lifecycle` homes, exactly as today); a home without `lifecycle`
            // gets the UNBOUND port.
            let mut bound_history_for_api: Option<
                Arc<dyn advance_client_api::BoundHistoryReadPort>,
            > = None;
            let mut unbound_history_for_api: Option<
                Arc<dyn advance_client_api::UnboundHistoryReadPort>,
            > = None;
            match (
                contract219_projector.as_ref(),
                observation_carrier_store.as_ref(),
            ) {
                (Some(projector), Some(carriers)) => {
                    match Contract219HistoryAdapter::new_tracked(
                        Arc::clone(read),
                        Arc::clone(projector),
                        Arc::clone(carriers),
                        &mut started.adapter_workers,
                    ) {
                        Ok(history) => bound_history_for_api = Some(Arc::new(history)),
                        Err(error) => history_unavailable(error),
                    }
                }
                (None, None) => match UnboundHistoryAdapter::new_tracked(
                    Arc::clone(read),
                    &mut started.adapter_workers,
                ) {
                    Ok(history) => unbound_history_for_api = Some(Arc::new(history)),
                    Err(error) => history_unavailable(error),
                },
                // Unreachable: the projector and the carrier store both exist iff
                // `lifecycle`. No history adapter, as v0.1.26's `_ => None`, and the
                // log says why.
                (Some(_), None) | (None, Some(_)) => history_unavailable(
                    "the CONTRACT-219 projector and the observation carrier store were not composed together"
                        .into(),
                ),
            }
            // ADR 2026-10-03 D4: the CONTRACT-185 event adapter on every home,
            // independent of CONTRACT-219.
            let events_for_api: Option<Arc<dyn advance_client_api::ClientEventProvider>> =
                match Contract185EventAdapter::new_tracked(
                    Arc::clone(read),
                    client_event_retention_days,
                    &mut started.adapter_workers,
                ) {
                    Ok(events) => Some(Arc::new(events)),
                    Err(error) => {
                        history_unavailable(error);
                        None
                    }
                };
            // No grant intake (no `grant`) ⇒ nothing can park ⇒ a list-only port
            // answering `{requests: []}`; with an intake and no CONTRACT-219 the
            // list stays unwired (never `[]`).
            let pending_list_for_api: Option<Arc<dyn advance_client_api::PendingGrantListPort>> =
                if grant_approval_intake.is_none() {
                    no_intake_pending_list(NoIntakePendingGrants::new(), &log)
                } else {
                    None
                };
            // The tools view at bind (D4); the late install replaces it.
            let bind_time_tools: Arc<dyn advance_client_api::ToolsProvider> =
                Arc::new(BindTimeToolsProvider::new(skills_root.clone()));
            let grant_approval_for_api = grant_approval_intake.clone();
            let projector_for_api = contract219_projector.clone();
            let leak_for_api = Arc::clone(&public_leak_detector);
            let ingress_for_api = client_ingress_store.clone();
            let replies_for_api = reply_registry.clone();
            let ingress_port = progress_lifecycle
                .as_ref()
                .map(|activation| activation.execution_ingress.clone());
            let run_mgr_for_api = run_manager.clone();
            // Packs family: the ONE production registry + an installer over `RuntimeConfig.pack`
            // (same trust roots / registry url / catalog rules as `advance pack install`). A
            // successful install / uninstall applies the pack set to the running runtime before
            // the response returns.
            let pack_admin_for_api: Arc<dyn advance_client_api::PackAdminProvider> = Arc::new(
                crate::client_api_packs::WiredPackAdminProvider::new(
                    pack_wiring.registry.clone(),
                    pack_wiring.packs_dir.clone(),
                    runtime_config.pack.clone(),
                    env!("CARGO_PKG_VERSION"),
                )
                .with_process_policy(processes)
                .with_pack_runtime(Arc::clone(&pack_runtime))
                .with_workflows(Arc::clone(&pack_wiring.materializer), root_uid.as_str())
                .with_extension_capabilities(
                    effective.extension_names().map(String::from).collect(),
                ),
            );
            // Secrets family: the home's secrets
            // mode over the same runtime-config.yaml write chain the selected-provider
            // rewrite uses; `set-mode` only rewrites YAML (applies at the next start).
            let secrets_admin_for_api: Arc<dyn advance_client_api::SecretsAdminProvider> = Arc::new(
                crate::client_api_secrets::WiredSecretsAdmin::new(workspace.to_path_buf()),
            );
            // Schema + entities families (lane E3): over the `data` host tool's store, when the
            // fs primitives gave us one (otherwise the routes answer `module_unavailable`).
            let entities_for_api: Option<Arc<dyn advance_client_api::EntityProvider>> =
                data_store_for_api.clone().map(|store| {
                    Arc::new(crate::client_api_entities::WiredEntityProvider::new(store))
                        as Arc<dyn advance_client_api::EntityProvider>
                });
            let git_for_api: Arc<dyn advance_client_api::GitHistoryProvider> =
                Arc::new(crate::client_api_git::WiredGitHistoryProvider::new(
                    workspace.to_path_buf(),
                    meta_maintainer.clone(),
                    git_queue_owner
                        .clone()
                        .map(|queue| queue as Arc<dyn UserCommitLane>),
                ));
            let files_for_api: Option<Arc<dyn advance_client_api::FilesProvider>> =
                files_core.as_ref().map(|core| {
                    Arc::new(crate::client_api_files::WiredFilesProvider::new(
                        Arc::clone(core),
                        GitHistoryReader::new(workspace.to_path_buf()),
                    )) as Arc<dyn advance_client_api::FilesProvider>
                });
            let tree_for_api = agent_tree_snapshot.clone();
            let tree_store_for_api = agent_tree.clone();
            let root_colon_for_api = root_colon.clone();
            let root_uid_for_api = root_uid.clone();
            let root_handle_for_api = root.handle.clone();
            let workspace_for_api = workspace.to_path_buf();
            let reconciler_for_api = Arc::clone(&execution_reconciler);
            let webhook_router_for_api = Arc::clone(&webhook_router);
            // The factory runs inside the bind and moves its captures, so the run-control
            // worker it starts is registered through a shared list read after the bind.
            let run_control_workers: Arc<
                std::sync::Mutex<Vec<Arc<dyn crate::client_api_adapters::WorkerControl>>>,
            > = Arc::default();
            let run_control_workers_for_api = Arc::clone(&run_control_workers);
            let loopback_secret_opt: Option<Arc<str>> =
                if admission == Admission::SameUserLoopbackWithSecret {
                    use rand::RngCore;
                    let mut bytes = [0u8; 32];
                    rand::thread_rng().fill_bytes(&mut bytes);
                    let secret = hex::encode(bytes);
                    let _ = advance_home::write_client_api_secret(workspace, &secret);
                    Some(Arc::from(secret))
                } else {
                    None
                };
            let loopback_secret_for_api = loopback_secret_opt.clone();
            let factory = move |address: std::net::SocketAddr| {
                let mut config = client_api_config_base;
                match admission {
                    Admission::SameUserLoopback => {
                        config.allowed_origins = vec![format!("http://{address}")];
                    }
                    Admission::SameUserLoopbackWithSecret => {
                        config.allowed_origins = vec![format!("http://{address}")];
                        config.loopback_login_secret = loopback_secret_for_api.clone();
                    }
                    Admission::InProcessOnly => {
                        config.session_admission =
                            advance_client_api::SessionAdmission::InProcessOnly;
                    }
                }
                let mut api = advance_client_api::ClientApi::new(config);
                let mut workers = run_control_workers_for_api
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let mut parts = crate::client_api_adapters::FirstPartyClientCompose {
                    run: Some(Arc::new(
                        crate::client_api_adapters::RunManagerRunControl::new_tracked(
                            run_mgr_for_api.clone(),
                            tree_for_api.clone(),
                            &mut workers,
                        ),
                    )),
                    mailbox: Some(ingress_for_api.clone()),
                    ingress: ingress_port.clone(),
                    replies: Some(replies_for_api.clone()),
                    serve_agent: Some(root_colon_for_api.clone()),
                    agent_tree: tree_for_api.clone(),
                    tools: Some(bind_time_tools),
                    history: bound_history_for_api,
                    unbound_history: unbound_history_for_api,
                    events: events_for_api,
                    cursor: Some(Arc::clone(&client_cursor_codec)),
                    leak_detector: Some(Arc::clone(&leak_for_api)),
                    pending_grants_list: pending_list_for_api,
                    llm_delta_hub: llm_delta_hub_opt.clone(),
                    agents: agent_admin_for_api
                        .clone()
                        .map(|a| a as Arc<dyn advance_client_api::AgentAdminProvider>),
                    costs: Some(Arc::new(crate::client_api_costs::LedgerCostProvider::new(
                        Arc::clone(&cost_ledger_for_api),
                    ))),
                    packs: Some(pack_admin_for_api.clone()),
                    providers: Some(provider_admin_for_api.clone()
                        as Arc<dyn advance_client_api::ProviderAdminProvider>),
                    secrets: Some(secrets_admin_for_api.clone()),
                    entities: entities_for_api.clone(),
                    git: Some(git_for_api.clone()),
                    files: files_for_api.clone(),
                    executions: Some(Arc::new(
                        crate::client_api_executions::WiredExecutionsAdminProvider::new_tracked(
                            reconciler_for_api,
                            root_uid_for_api.clone(),
                            root_handle_for_api.clone(),
                            tree_store_for_api,
                            &mut workers,
                        ),
                    )),
                    conversation: Some(Arc::new(
                        crate::client_api_conversation::AgentConversationAdapter::new(
                            workspace_for_api,
                            root_uid_for_api,
                            root_handle_for_api,
                            tree_for_api,
                        ),
                    )),
                    webhook_dispatch: Some(
                        webhook_router_for_api as Arc<dyn advance_client_api::WebhookDispatchPort>,
                    ),
                    ..Default::default()
                };
                if let Some(projector) = projector_for_api.as_ref() {
                    parts.redactor = Some(projector.redactor());
                    parts.grants = grant_approval_for_api.as_ref().map(|intake| {
                        Arc::new(crate::client_api_adapters::Contract219GrantAdapter::new(
                            Arc::clone(intake),
                            Arc::clone(projector),
                        ))
                            as Arc<dyn advance_client_api::BoundGrantApprovalPort>
                    });
                }
                drop(workers);
                api = crate::client_api_adapters::compose_first_party_client(api, parts);
                extension_families.install(&mut api);
                Arc::new(api)
            };
            let bound =
                advance_client_api::ClientApiServer::bind_local_factory(port, factory).await;
            started.adapter_workers.append(
                &mut run_control_workers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            );
            match bound {
                Ok(server) => {
                    probe_record!(probe, |record| {
                        record.client_api = Some(Arc::downgrade(&server.api()));
                        record.listeners.push(("client_api", server.local_addr()));
                    });
                    match admission {
                        Admission::SameUserLoopback | Admission::SameUserLoopbackWithSecret => log.err(
                            log_keys::CLIENT_API_LISTENING,
                            format!(
                                "advance: Client API and Web Console listening at http://{}",
                                server.local_addr()
                            ),
                        ),
                        Admission::InProcessOnly => log.err(
                            log_keys::CLIENT_API_LISTENING_IN_PROCESS,
                            format!(
                                "advance: Client API listening at http://{} (in-process sessions only)",
                                server.local_addr()
                            ),
                        ),
                    }
                    if write_discovery {
                        let _ = advance_home::write_client_api_discovery(
                            workspace,
                            std::process::id(),
                            &format!("http://{}", server.local_addr()),
                        );
                    }
                    Some(server)
                }
                Err(error) if admission == Admission::InProcessOnly => {
                    return Err(WiringFailure {
                        error: WiringError::Compose(ComposeError::Listener(format!(
                            "failed to bind Client API listener: {error}"
                        ))),
                        partial: started,
                    });
                }
                Err(error) => {
                    log.err(
                        log_keys::CLIENT_API_UNAVAILABLE,
                        format!("advance: Client API unavailable (loopback bind failed): {error}"),
                    );
                    None
                }
            }
        }
        // No Client API: nothing is bound and no adapter thread is started.
        (ClientApiOptions::Off, _) | (_, None) => None,
    };

    let tools_grant_reader: Option<Arc<dyn ToolsGrantReader>> =
        Some(Arc::new(ToolsGrantReaderImpl::new(cap_grant.store.clone())));
    // The sweeper task goes back where its owners read it.
    cap_grant.sweeper_handle = started.cap_grant_sweeper_handle.take();
    let git_gc_task = if git_queue_owner.is_some() {
        advance_git::GcTask::spawn(workspace.to_path_buf(), git_config_for_gc).ok()
    } else {
        None
    };
    Ok((
        host,
        WiringHandles {
            root_agent_id: root_uid.clone(),
            root_mailbox_id: root_colon.clone(),
            turn_control,
            cap_grant,
            grant_approval_intake,
            perchild_manager,
            crash_cascade_sink: perchild_crash_sink,
            breaker_subscriber: started.breaker_subscriber.take(),
            event_bus: bus_concrete,
            event_bus_dyn,
            observability_read_api,
            contract218_runtime,
            observation_carrier_store,
            contract219_projector,
            client_api_server,
            git_queue_owner,
            git_gc_task,
            git_queue: git_queue_handle,
            files_core: files_core.clone(),
            meta_maintainer: meta_maintainer.clone(),
            vault_maintenance: meta_maintainer.as_ref().map(|maintainer| {
                let indexer: Option<Arc<dyn cap_memory::DescriptionIndexer>> =
                    match (llm_gateway.as_ref(), vlm_extractor.as_ref()) {
                        (Some(gw), Some(vlm)) => {
                            let gw_dyn: Arc<dyn cap_llm::LlmGatewayInternal> =
                                Arc::clone(gw) as Arc<dyn cap_llm::LlmGatewayInternal>;
                            Some(Arc::new(
                                crate::vlm_indexer::VlmDescriptionIndexer::new(
                                    gw_dyn,
                                    Arc::clone(vlm),
                                    workspace.to_path_buf(),
                                )
                                .with_meta(Some(Arc::clone(maintainer)))
                                .with_log(log.clone()),
                            ))
                        }
                        _ => None,
                    };
                crate::vault_maintenance::VaultMaintenanceHandle::register(
                    workspace.to_path_buf(),
                    root_uid.as_str().to_string(),
                    files_core.clone(),
                    Arc::clone(maintainer),
                    indexer,
                )
            }),
            git_repo_status,
            run_manager,
            await_manager: await_manager_handle,
            auto_loop_driver,
            run_config,
            llm_gateway,
            callable_dispatcher,
            llm_stream_reaper,
            vlm_extractor,
            memory_store,
            messaging_store,
            client_ingress_store,
            reply_registry,
            channel_runtime,
            progress_lifecycle,
            agent_tree_snapshot,
            agent_tree: agent_tree.clone(),
            agent_spawner: agent_spawner.clone(),
            agent_admin,
            secret_store: secret_store.clone(),
            extension_secret_store,
            provider_admin: Some(provider_admin),
            chatgpt_sign_in,
            decomposition_store,
            memory_root,
            l6: l6_home,
            skills_root,
            skill_turn_runtime: skill_turn_runtime_handle,
            repetition_guard: repetition_guard_handle,
            tool_registry: tool_registry_handle,
            web_status: Some(advance_shared_types::web_search::WebRunStatus {
                mode: web_cfg_snapshot.mode,
                index_cutoff: web_cfg_snapshot.kb_index_cutoff.clone(),
            }),
            evidence_ids: Arc::clone(&evidence_ids),
            tools_grant_reader,
            web_grant: web_grant_handle,
            pack: pack_wiring,
            pack_runtime,
            mcp: mcp_runtime,
            adapter_workers: std::mem::take(&mut started.adapter_workers),
            packs_watcher: started.packs_watcher.take(),
            extension_holds: std::mem::take(&mut started.extension_holds),
            claimed_preflight: started.claimed_preflight.take(),
            execution_reconciler,
            contractors_manager: contractors_manager_handle,
            trigger_bus,
            webhook_router,
        },
    ))
}

/// Load the real master key (64 hex chars = 32 bytes) for `RuntimeConfig.secrets` through
/// the cap-secrets factory. File sources (`env-var` / `keychain`) keep the pre-existing
/// never-mint precedence (env → workspace file → `keyring`; the whole set→resolve chain uses
/// one key, cli/tests/secrets_roundtrip.rs). `keychain-sync` uses env → keychain master
/// item, and mints a keychain item only when the namespace holds no ciphertext yet (a fresh
/// keychain-sync home has no `advance init` mint to lean on); `master.key` is never used in
/// that mode.
pub(crate) fn load_real_master_key(
    workspace: &Path,
    secrets: &SecretsConfig,
) -> Result<Zeroizing<[u8; 32]>, CliWiringError> {
    let policy = match cap_secrets::backend_of(secrets) {
        cap_secrets::SecretsBackend::File => cap_secrets::MasterKeyPolicy::Resolve,
        cap_secrets::SecretsBackend::KeychainSync => cap_secrets::MasterKeyPolicy::Ensure,
    };
    cap_secrets::load_master_key_for(workspace, secrets, &DefaultEntryProvider, None, policy)
        .map_err(CliWiringError::MasterKey)
}

/// Build the AC-15 caller-dependency policy from `secrets.dependencies`
/// (Wave-18 Lane-3, MODULE-012-AC-15). Returns `Some(policy)` iff the operator
/// declared at least one `<agent-id> → [secret-name]` mapping; an empty map
/// returns `None` so [`register_secrets_capability`] selects the permissive
/// handler (byte-identical to pre-Wave-18 — the gate is operator-opt-in). The
/// resulting [`DeclaredDependencyPolicy`] keys on the BARE
/// `HostCallContext.agent_id` (e.g. the production-stamped `root`);
/// each agent's `Vec<String>` allowlist becomes a `HashSet` for O(1) membership.
///
/// `pub` so the cli integration test (`tests/secrets_dep_check.rs::T15h`) can
/// pin the config→policy mapping directly.
pub fn build_secrets_dependency_policy(
    secrets: &SecretsConfig,
) -> Option<Arc<dyn CallerDependencyPolicy>> {
    if secrets.dependencies.is_empty() {
        return None;
    }
    let by_agent: std::collections::HashMap<String, std::collections::HashSet<String>> = secrets
        .dependencies
        .iter()
        .map(|(agent, names)| (agent.clone(), names.iter().cloned().collect()))
        .collect();
    Some(Arc::new(DeclaredDependencyPolicy::new(by_agent)))
}

/// Register the `agent-secrets::secret-exists` host function, selecting the
/// GATED handler (over a [`DeclaredDependencyPolicy`] built from
/// `secrets.dependencies`) when the operator configured a caller-dependency
/// allowlist, else the permissive handler. Operator-opt-in: an absent/empty
/// `dependencies` map reproduces pre-Wave-18 behaviour byte-for-byte
/// (MODULE-012-AC-15 / REQ-183).
pub(crate) fn register_secrets_capability(
    registry: &dyn advance_runtime::host_registry::HostRegistry,
    store: Arc<SecretStore>,
    secrets: &SecretsConfig,
) {
    match build_secrets_dependency_policy(secrets) {
        Some(policy) => register_agent_secrets_with_policy(registry, store, policy),
        None => register_agent_secrets(registry, store),
    }
}

// ---------------------------------------------------------------------------
// cap-llm "NotWired" fail-closed execution trio (BS-1)
// ---------------------------------------------------------------------------
//
// cap-llm is REGISTERED in BS-1 (host fns linked at L0) but live LLM execution
// is deferred to BS-3. These cli-local stubs let the `LlmGateway` be
// constructed today without shipping a deceptive mock: any actual
// `agent-llm/generate` call fails closed via the executor. BS-3 replaces the
// whole trio with the production reqwest executor (cap-http "Slice E") + the
// real run-loop budget/repetition guard.
//
// On the BS-1 WIT path the budget/repetition stubs are unreachable
// (`HostCallContext.run_id == None`, so `LlmGateway::generate` skips the budget
// preflight); they exist purely as construction args.

/// Fail-closed `HttpExecutor`: every request errors. Superseded in Slice BS-3 by
/// `cap_http::ReqwestHttpExecutor` (wired above); kept as a documented reference
/// fallback for the no-LLM-provider case.
#[allow(dead_code)]
struct NotWiredHttpExecutor;

#[async_trait]
impl HttpExecutor for NotWiredHttpExecutor {
    async fn execute(
        &self,
        _req: &HttpRequest,
        _redirect_check: Arc<dyn RedirectCheck>,
    ) -> Result<HttpResponse, ExecutorError> {
        // "LLM executor not wired (BS-3)". `Transport` is the closest
        // "could not perform HTTP" variant.
        Err(ExecutorError::Transport)
    }
}

// `NotWiredRunBudget` removed (Phase-3 kickoff): the production gateway is now
// wired with the real `RunManager::budget()` (see step 5f), so the fail-closed
// budget stub is dead. The repetition guard stays NotWired (multi-step deferred).

/// No-op `RepetitionGuardCheck`: passes everything. Retained as a fallback
/// construction arg for test shims when no live `RepetitionGuard` is built.
#[allow(dead_code)]
struct NotWiredRepetitionGuard;

impl RepetitionGuardCheck for NotWiredRepetitionGuard {
    fn record_tool_call(&self, _agent_id: &str, _sig: ToolCallSignature) -> RepetitionDecision {
        RepetitionDecision::Pass
    }
    fn record_output(&self, _agent_id: &str, _output_hash: OutputHash) -> RepetitionDecision {
        RepetitionDecision::Pass
    }
}

struct RuntimeExecutionBreakerGate {
    bus: Arc<dyn advance_runtime::circuit_breaker::CircuitBreakerBus>,
}

impl advance_scheduler::hook::ExecutionBreakerGate for RuntimeExecutionBreakerGate {
    fn is_open_execution_kind(&self, kind: &str) -> Option<String> {
        self.bus.is_open_execution_kind(kind)
    }

    fn is_open_agent(&self, agent_id: &str) -> Option<String> {
        self.bus.is_open_agent(agent_id)
    }
}

// `yaml_declares_active_capability` was factored into `crate::agent_config`
// (/dev WS-A) as the single source of truth shared with the agent-loop's
// `active_capabilities`; the `declares` closure above calls it there.

// ─────────────────────────────────────────────────────────────────────────
// Wave-20 (build-only) — MODULE-014 turn-end persistence seam.
// ─────────────────────────────────────────────────────────────────────────

/// Construct the MODULE-014 turn-end persistence driver
/// (`cap_skills::SkillTurnPersistenceDriver`) over a shared `SkillStore` + its
/// per-op coordinator, with the default runtime-private flusher. This realises
/// the MODULE-017-AC-22 legs (b) flush-retry-once + (c) commit-failure
/// in-memory rollback + re-enqueue.
///
/// **LIVE (2026-07-01 skill-persist lane; prose de-staled 2026-07-03)**: the
/// driver built here is wrapped by `SkillTurnRuntime` (below) and driven
/// once-per-turn from the scheduler's turn-persistence boundary (the cli
/// serving-loop builder installs `SkillTurnBoundary`). AC-22 is `passed`; the
/// §3.6 (ccc) flip-blockers are closed (2026-07-03 — crash-atomic lease
/// journals, bounded quarantining reconcile, single-track durable retry;
/// delete runs with a sidecar-aware dir-snapshot restore).
fn build_skill_turn_persistence(
    shared_store: Arc<tokio::sync::Mutex<cap_skills::SkillStore>>,
    coordinator: Arc<cap_skills::SkillPersistenceCoordinator>,
) -> cap_skills::SkillTurnPersistenceDriver {
    let flusher: Arc<dyn cap_skills::RuntimePrivateFlush> =
        Arc::new(cap_skills::StoreDraftFlush::new(Arc::clone(&shared_store)));
    cap_skills::SkillTurnPersistenceDriver::new(shared_store, coordinator, flusher)
}

#[cfg(test)]
mod build_llm_gateway_tests;

#[cfg(test)]
#[path = "reserved_user_tests.rs"]
mod reserved_user_tests;
