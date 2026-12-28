//! CLI-served `AgentAdminProvider` (CONTRACT-190 agents family) over the production agent tree.
//!
//! The adapter binds the SAME `AgentTreeStore` every daemon consumer reads, the production
//! spawner (`DefaultSpawner` + the per-child serve observer, so a client-created child is served
//! exactly like a runtime `spawn-child`), a `DefaultTerminateController` composed with the real
//! grant/run/mailbox/workspace cascades (+ the per-child `LoopCascade` when messaging is wired),
//! and the built-in template registry.
//!
//! Persistence: the daemon's tree is in-memory. A client-created child is recorded in the root
//! `.agent/config.yaml` `agents:` hierarchy block (the MODULE-005-AC-25 boot materializer's
//! input) — alias / template / target-path / `capabilities` — so it is re-materialized at the
//! next daemon start with the capability set it was created (or last updated) with; a delete
//! removes the declaration.
//! The root document is rewritten through `serde_yml` (comments are not preserved). A child whose
//! parent is itself undeclared (a guest-spawned, non-persisted parent) is created live but not
//! persisted, because the parent will not exist after a restart either.
//!
//! Config-document rule (`:update`): a replacement document that carries no top-level `agents`
//! key keeps the agent's existing `agents:` block (the hierarchy is managed through create/delete,
//! never silently dropped by a capabilities edit); a document that carries `agents` replaces it and
//! is validated with the same schema the boot materializer uses. Every write of the ROOT document
//! (create / delete / capability update / root config edit) is additionally checked for boot
//! consistency: each declared child's `capabilities` must be covered by its parent's (the root's
//! active capabilities for top-level children), otherwise the request is refused — the API can
//! never persist a hierarchy the next daemon start would abort on.
//!
//! Lane agent-llm-policy (2026-09-16): a create/update `llm` block is written as the top-level
//! `llm:` key of the TARGET agent's own `.agent/config.yaml` (every other key kept; the root's
//! document included). `llm.provider` must name an `llm-providers[].id` of the LIVE runtime
//! config (`RuntimeConfigProvider::current()`), otherwise `UnknownProvider`. The gateway's
//! `WorkspaceAgentLlmPolicy` re-reads the file by mtime, so the block applies at the agent's
//! next LLM call — no restart.

use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use advance_client_api::agents::{
    validate_display_name, AgentControlAction, ClientAgentActivityState, ClientAgentCapability,
    ClientAgentConfig, ClientAgentControlRequest, ClientAgentControlResult,
    ClientAgentDeclaredChild, ClientAgentDeleteResult, ClientAgentDetail, ClientAgentLlm,
    ClientAgentSummary, ClientAgentTemplate, ClientAgentsMd, ClientCreateAgentRequest,
    ClientDeleteAgentRequest, ClientSetAgentsMdRequest, ClientStopAgentRequest,
    ClientUpdateAgentRequest, MAX_AGENTS_MD_BYTES, MAX_AGENT_CONFIG_BYTES,
};
use advance_client_api::{AgentAdminProvider, ClientApi, ClientCapParam, ProviderError};
use advance_home::{TopLevelDisplayName, DISPLAY_NAME_KEY};
use advance_shared_types::agent_tree::{derive_agent_id, MAX_AGENT_ID_LEN};

/// Bound on the `-n` suffix search when a derived handle collides.
const MAX_HANDLE_SUFFIX: u32 = 1000;

/// Skip a handle that folds to the reserved `user` namespace (`user-2`, then `user-3`…).
fn skip_reserved_user_handle(base: &str, taken: impl Fn(&str) -> bool) -> Option<String> {
    let reserved_user = base.eq_ignore_ascii_case("user");
    if !reserved_user && !taken(base) && base != "agent" {
        return Some(base.to_string());
    }
    let stem = if reserved_user { "user" } else { base };
    for n in 2..=MAX_HANDLE_SUFFIX {
        let candidate = format!("{}-{n}", &stem[..stem.len().min(MAX_AGENT_ID_LEN - 4)]);
        if !taken(&candidate) {
            return Some(candidate);
        }
    }
    None
}
use advance_messaging::MailboxStore;
use advance_run_manager::RunManager;
use advance_runtime::config::RuntimeConfigProvider;
use advance_shared_types::agent_tree::{
    AgentId, AgentKind, AgentNode, AgentStatus, AgentTreeReader, AgentTreeSnapshot, Capability,
};
use advance_shared_types::capability::{CapParams, CapabilityId};
use advance_shared_types::mailbox::{Message, MessageKind};
use advance_shared_types::run::TaskRunStatus;
use advance_shared_types::turn_cancel::TurnCancelPort;
use cap_grant::{GrantApprovalIntake, GrantStore};
use cap_lifecycle::spawn::{
    SpawnChildConfig, SpawnObserver, SpawnSubConfig, Spawner, SpawnerSubsetGate,
};
use cap_lifecycle::templates::TemplateResolver;
use cap_lifecycle::terminate::{LoopCascade, MailboxCascade, MemoryArchiver, TerminateController};
use cap_lifecycle::{
    atomic_write, AgentTreeStore, DefaultTerminateController, FsMemoryArchiver, FsWorkspaceCleanup,
    GrantRevokeCascade, LifecycleError, RunManagerCascade, SpawnError,
};
use serde_yml::{Mapping, Value};

use crate::agent_config::{
    parse_agent_llm_config, parse_agents_config_with, read_agent_yaml, upsert_llm_block, AgentDecl,
    AgentLlmDecl,
};
use crate::effective_capabilities::{
    is_whole_capability, EffectiveCapabilities, EffectiveSubsetGate,
};

const AGENT_DIR: &str = ".agent";
const CONFIG_FILE: &str = "config.yaml";
const AGENTS_MD_FILE: &str = "AGENTS.md";
const MAX_PROJECTED_PARAMS: usize = 64;
const MAX_PROJECTED_PARAM_BYTES: usize = 4096;

/// Result of a caller-scoped conversational spawn (`lifecycle__spawn_child` / `lifecycle__spawn_sub`).
#[derive(Debug, Clone)]
pub struct CallerSpawnOutcome {
    pub detail: ClientAgentDetail,
    pub omitted_capabilities: Vec<String>,
}

/// Live runtime dependencies wired onto [`AgentAdminAdapter`] so `ClientAgentSummary` projects
/// real turn/approval/pause activity and `:stop` / `:pause` / `:resume` preempt active turns
/// without cyclic dependencies (`CONTRACT-259`).
#[derive(Clone)]
pub struct AgentRuntimeControlDeps {
    pub turn_control: Arc<advance_scheduler::TurnControlRegistry>,
    pub stream_reaper: Option<Arc<cap_llm::AgentStreamReaper>>,
    pub mailbox_store: Arc<MailboxStore>,
    pub mailbox_resolver: MailboxKeyResolver,
    pub run_manager: Arc<RunManager>,
    pub grant_intake: Option<Arc<GrantApprovalIntake>>,
}

/// The production `AgentAdminProvider`.
pub struct AgentAdminAdapter {
    tree: AgentTreeStore,
    spawner: Arc<dyn Spawner>,
    terminator: Arc<dyn TerminateController>,
    templates: Arc<dyn TemplateResolver>,
    root_id: AgentId,
    workspace_root: PathBuf,
    /// The live runtime config: `llm.provider` ids are validated against its `llm-providers`.
    config: Arc<dyn RuntimeConfigProvider>,
    /// Serializes every mutation: tree edits + root-config rewrites must not interleave.
    mutation: Mutex<()>,
    /// Known ∪ extension capabilities this composition admits.
    capabilities: EffectiveCapabilities,
    /// Optional live turn/pause/activity wiring (`Some` in full daemon/composed runtimes).
    runtime_control: Option<AgentRuntimeControlDeps>,
    /// Optional live executions reconciler for `automation_count` / `service_count` /
    /// `running_service_count` projections (`CONTRACT-260`).
    execution_reconciler: Option<Arc<advance_scheduler::execution_reconciler::ExecutionReconciler>>,
}

impl AgentAdminAdapter {
    pub fn new(
        tree: AgentTreeStore,
        spawner: Arc<dyn Spawner>,
        terminator: Arc<dyn TerminateController>,
        templates: Arc<dyn TemplateResolver>,
        root_id: AgentId,
        config: Arc<dyn RuntimeConfigProvider>,
    ) -> Self {
        let workspace_root = tree.workspace_root().to_path_buf();
        Self {
            tree,
            spawner,
            terminator,
            templates,
            root_id,
            workspace_root,
            config,
            mutation: Mutex::new(()),
            capabilities: EffectiveCapabilities::default(),
            runtime_control: None,
            execution_reconciler: None,
        }
    }

    /// Admit this composition's effective capability set (create/update charset,
    /// hierarchy check, subset gate).
    pub fn with_effective_capabilities(mut self, capabilities: EffectiveCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Attach live turn-control, stream-reaper, mailbox, run-manager, and grant-intake handles
    /// so `ClientAgentSummary` projects live `activity_state` / `active_turn_id` and
    /// `:stop` / `:pause` / `:resume` operate directly on the live runtime (`CONTRACT-259`).
    pub fn with_runtime_control(mut self, deps: AgentRuntimeControlDeps) -> Self {
        self.runtime_control = Some(deps);
        self
    }

    /// Attach the live [`advance_scheduler::execution_reconciler::ExecutionReconciler`] so
    /// `ClientAgentSummary` reports real `automation_count`, `service_count`, and
    /// `running_service_count` (`CONTRACT-260`).
    pub fn with_execution_reconciler(
        mut self,
        reconciler: Arc<advance_scheduler::execution_reconciler::ExecutionReconciler>,
    ) -> Self {
        self.execution_reconciler = Some(reconciler);
        self
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    // ── projections ──────────────────────────────────────────────────────────────────────────

    /// The node addressed by a HANDLE (the family's `{agent_id}` path parameter).
    fn node(&self, handle: &str) -> Result<AgentNode, ProviderError> {
        self.tree
            .node_by_handle(handle)
            .ok_or_else(|| ProviderError::NotFound("agent".into()))
    }

    fn handle_of(&self, id: &AgentId) -> String {
        self.tree.handle(id).unwrap_or_else(|| id.0.clone())
    }

    /// The handle a create settles on: the requested one, else derived from the display name
    /// (`-2`, `-3`… on a collision; `agent-<n>` when nothing derivable survives).
    fn settle_handle(&self, request: &ClientCreateAgentRequest) -> Result<String, ProviderError> {
        if let Some(handle) = &request.agent_id {
            if self.tree.node_by_handle(handle).is_some() {
                return Err(ProviderError::AlreadyExists("agent id".into()));
            }
            return Ok(handle.clone());
        }
        let base = request
            .display_name
            .as_deref()
            .and_then(derive_agent_id)
            .unwrap_or_else(|| "agent".to_string());
        skip_reserved_user_handle(&base, |h| self.tree.node_by_handle(h).is_some())
            .ok_or_else(|| ProviderError::AlreadyExists("agent id".into()))
    }

    fn relative_path(&self, workspace: &Path) -> String {
        let rel = workspace
            .strip_prefix(&self.workspace_root)
            .unwrap_or(workspace);
        let parts: Vec<String> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if parts.is_empty() {
            ".".to_string()
        } else {
            parts.join("/")
        }
    }

    fn project_activity(
        &self,
        node: &AgentNode,
        handle: &str,
    ) -> (ClientAgentActivityState, Option<String>) {
        if node.status == AgentStatus::Failed {
            return (ClientAgentActivityState::Degraded, None);
        }
        let Some(rc) = self.runtime_control.as_ref() else {
            let state = match node.status {
                AgentStatus::Paused => ClientAgentActivityState::Paused,
                AgentStatus::Failed => ClientAgentActivityState::Degraded,
                AgentStatus::Active | AgentStatus::Terminated => ClientAgentActivityState::Idle,
            };
            return (state, None);
        };
        let active_turn_id = rc.turn_control.active_turn_id(&node.id.0);
        if node.status == AgentStatus::Paused || rc.turn_control.is_agent_paused(&node.id.0) {
            return (ClientAgentActivityState::Paused, active_turn_id);
        }
        let colon_key = (rc.mailbox_resolver)(&node.id.0);
        let matches_caller =
            |caller: &str| caller == node.id.0 || caller == handle || caller == colon_key;
        let mut any_run_paused = false;
        let mut any_run_suspended = false;
        for run in rc.run_manager.list_runs() {
            if !matches_caller(&run.controller_agent) {
                continue;
            }
            match run.status {
                TaskRunStatus::Paused => any_run_paused = true,
                TaskRunStatus::Suspended => any_run_suspended = true,
                _ => {}
            }
        }
        if any_run_paused {
            return (ClientAgentActivityState::Paused, active_turn_id);
        }
        if let Some(intake) = rc.grant_intake.as_ref() {
            if intake
                .list_pending()
                .iter()
                .any(|p| matches_caller(&p.caller))
            {
                return (ClientAgentActivityState::AwaitingApproval, active_turn_id);
            }
        }
        if any_run_suspended {
            return (ClientAgentActivityState::AwaitingChildren, active_turn_id);
        }
        if active_turn_id.is_some() {
            return (ClientAgentActivityState::Working, active_turn_id);
        }
        (ClientAgentActivityState::Idle, None)
    }

    fn summary(&self, node: &AgentNode) -> ClientAgentSummary {
        let handle = self.handle_of(&node.id);
        let (activity_state, active_turn_id) = self.project_activity(node, &handle);
        let counts = self
            .execution_reconciler
            .as_ref()
            .map(|rec| rec.counts_for_agent_keys(&[node.id.0.as_str(), handle.as_str()]))
            .unwrap_or_default();
        ClientAgentSummary {
            agent_id: handle,
            id: node.id.0.clone(),
            kind: kind_name(&node.kind).to_string(),
            parent: node.parent.as_ref().map(|p| self.handle_of(p)),
            status: status_name(&node.status).to_string(),
            workspace_path: self.relative_path(&node.workspace_path),
            template_ref: node.template_ref.clone(),
            display_name: TopLevelDisplayName::get(&node.workspace_path),
            activity_state,
            active_turn_id,
            automation_count: counts.automation_count,
            service_count: counts.service_count,
            running_service_count: counts.running_service_count,
        }
    }

    fn detail(&self, node: &AgentNode) -> ClientAgentDetail {
        let mut children: Vec<String> = self
            .tree
            .children_of(&node.id.0)
            .iter()
            .map(|c| self.handle_of(&AgentId(c.clone())))
            .collect();
        children.sort();
        ClientAgentDetail {
            agent: self.summary(node),
            config: project_config_with(
                read_config_document(&node.workspace_path).as_deref(),
                &self.capabilities,
            ),
            capabilities: node
                .capabilities
                .iter()
                .map(|c| c.id.as_str().to_string())
                .collect(),
            children,
        }
    }

    // ── root-config (`agents:` block) persistence ────────────────────────────────────────────

    fn root_workspace(&self) -> Result<PathBuf, ProviderError> {
        self.tree
            .get_node(&self.root_id)
            .map(|n| n.workspace_path)
            .ok_or_else(|| ProviderError::NotFound("agent".into()))
    }

    fn load_document(&self, workspace: &Path) -> Result<Mapping, ProviderError> {
        let path = workspace.join(AGENT_DIR).join(CONFIG_FILE);
        if std::fs::symlink_metadata(&path).is_err() {
            return Ok(Mapping::new());
        }
        let bytes = read_agent_yaml(workspace)
            .ok_or_else(|| ProviderError::Unavailable("agent config unreadable".into()))?;
        parse_mapping(&bytes)
            .map_err(|_| ProviderError::Unavailable("agent config unparseable".into()))
    }

    fn write_document(&self, workspace: &Path, doc: &Mapping) -> Result<(), ProviderError> {
        let text = serde_yml::to_string(&Value::Mapping(doc.clone()))
            .map_err(|_| ProviderError::Unavailable("agent config serialize".into()))?;
        // The rewritten hierarchy must still pass the boot materializer's schema + caps.
        parse_agents_config_with(Some(text.as_bytes()), &self.capabilities)
            .map_err(|_| ProviderError::InvalidRequest("declared hierarchy".into()))?;
        if workspace == self.root_workspace()? {
            check_hierarchy_capabilities_with(&text, &self.capabilities)?;
        }
        self.write_config_text(workspace, &text)
    }

    fn write_config_text(&self, workspace: &Path, text: &str) -> Result<(), ProviderError> {
        if text.len() > MAX_AGENT_CONFIG_BYTES {
            return Err(ProviderError::InvalidRequest(
                "agent config too large".into(),
            ));
        }
        let agent_dir = workspace.join(AGENT_DIR);
        if !is_real_dir(&agent_dir) {
            return Err(ProviderError::Unavailable("agent dir missing".into()));
        }
        atomic_write(&agent_dir.join(CONFIG_FILE), text.as_bytes())
            .map_err(|_| ProviderError::Unavailable("agent config write".into()))
    }

    /// Capabilities of `parent_handle` that are BOTH held on the live parent node AND covered by
    /// the persisted `root/.agent/config.yaml` hierarchy (when `parent_handle` is persisted there),
    /// so default Child capability inheritance never writes a declaration that fails
    /// [`check_hierarchy_capabilities_with`] on disk or at the next boot.
    fn persisted_parent_capabilities(
        &self,
        parent_handle: &str,
        parent_live: &[String],
    ) -> Vec<String> {
        let Ok(root_ws) = self.root_workspace() else {
            return Vec::new();
        };
        let bytes = read_agent_yaml(&root_ws);
        if parent_handle == self.handle_of(&self.root_id) {
            let root_doc_caps: Vec<String> =
                crate::agent_config::active_capabilities_with(bytes.as_deref(), &self.capabilities)
                    .into_iter()
                    .map(|c| c.capability.as_str().to_string())
                    .collect();
            return parent_live
                .iter()
                .filter(|c| root_doc_caps.contains(c))
                .cloned()
                .collect();
        }
        let Ok(decls) = parse_agents_config_with(bytes.as_deref(), &self.capabilities) else {
            return Vec::new();
        };
        fn find_decl_caps<'a>(decls: &'a [AgentDecl], alias: &str) -> Option<&'a [String]> {
            for decl in decls {
                if decl.alias == alias {
                    return Some(&decl.capabilities);
                }
                if let Some(found) = find_decl_caps(&decl.children, alias) {
                    return Some(found);
                }
            }
            None
        }
        match find_decl_caps(&decls, parent_handle) {
            Some(decl_caps) => parent_live
                .iter()
                .filter(|c| decl_caps.contains(c))
                .cloned()
                .collect(),
            // Undeclared (guest-spawned) parent: `record_declared_child` returns `Ok(false)` without
            // rewriting `root/.agent/config.yaml`, so live parent capabilities apply directly.
            None => parent_live.to_vec(),
        }
    }

    /// Record `alias` under `parent_id` in the root document. Returns `Ok(true)` when persisted,
    /// `Ok(false)` when the parent is not itself declared (nothing to nest under).
    fn record_declared_child(
        &self,
        parent_id: &str,
        alias: &str,
        template: &str,
        target_path: &str,
        capabilities: &[String],
    ) -> Result<bool, ProviderError> {
        let root_ws = self.root_workspace()?;
        let mut doc = self.load_document(&root_ws)?;
        let mut entry = Mapping::new();
        entry.insert(str_value("alias"), str_value(alias));
        entry.insert(str_value("template"), str_value(template));
        entry.insert(str_value("target-path"), str_value(target_path));
        if !capabilities.is_empty() {
            entry.insert(str_value("capabilities"), capabilities_value(capabilities));
        }
        let agents = decl_sequence_mut(&mut doc);
        // A stale declaration with the same alias (left behind by an older daemon) is replaced.
        remove_decl(agents, alias);
        if parent_id == self.handle_of(&self.root_id) {
            agents.push(Value::Mapping(entry));
        } else {
            match find_decl_mut(agents, parent_id) {
                Some(parent_decl) => {
                    children_sequence_mut(parent_decl).push(Value::Mapping(entry));
                }
                None => return Ok(false),
            }
        }
        self.write_document(&root_ws, &doc)?;
        Ok(true)
    }

    /// Remove `alias` (and its nested declarations) from the root document; returns the removed
    /// declaration so a failed cascade can restore it.
    fn remove_declared_child(&self, alias: &str) -> Result<Option<Value>, ProviderError> {
        let root_ws = self.root_workspace()?;
        let mut doc = self.load_document(&root_ws)?;
        let removed = match doc.get_mut(str_value("agents")) {
            Some(Value::Sequence(seq)) => remove_decl(seq, alias),
            _ => None,
        };
        if removed.is_some() {
            self.write_document(&root_ws, &doc)?;
        }
        Ok(removed)
    }

    /// Replace the persisted `capabilities:` of `alias`'s declaration. `Ok(false)` when the agent
    /// is not declared (a guest-spawned, non-persisted child).
    fn set_declared_capabilities(
        &self,
        alias: &str,
        capabilities: &[String],
    ) -> Result<bool, ProviderError> {
        let root_ws = self.root_workspace()?;
        let mut doc = self.load_document(&root_ws)?;
        let Some(Value::Sequence(agents)) = doc.get_mut(str_value("agents")) else {
            return Ok(false);
        };
        let Some(decl) = find_decl_mut(agents, alias) else {
            return Ok(false);
        };
        if capabilities.is_empty() {
            decl.remove(str_value("capabilities"));
        } else {
            decl.insert(str_value("capabilities"), capabilities_value(capabilities));
        }
        self.write_document(&root_ws, &doc)?;
        Ok(true)
    }

    /// Rename the declaration alias of `alias` to `new_alias` (`Ok(false)` when not declared).
    fn rename_declared_child(&self, alias: &str, new_alias: &str) -> Result<bool, ProviderError> {
        let root_ws = self.root_workspace()?;
        let mut doc = self.load_document(&root_ws)?;
        let Some(Value::Sequence(agents)) = doc.get_mut(str_value("agents")) else {
            return Ok(false);
        };
        let Some(decl) = find_decl_mut(agents, alias) else {
            return Ok(false);
        };
        decl.insert(str_value("alias"), str_value(new_alias));
        self.write_document(&root_ws, &doc)?;
        Ok(true)
    }

    fn restore_declared_child(&self, parent_id: &str, decl: Value) -> Result<(), ProviderError> {
        let root_ws = self.root_workspace()?;
        let mut doc = self.load_document(&root_ws)?;
        let agents = decl_sequence_mut(&mut doc);
        if parent_id == self.handle_of(&self.root_id) {
            agents.push(decl);
        } else if let Some(parent_decl) = find_decl_mut(agents, parent_id) {
            children_sequence_mut(parent_decl).push(decl);
        } else {
            return Ok(());
        }
        self.write_document(&root_ws, &doc)
    }

    // ── llm policy block (lane agent-llm-policy) ─────────────────────────────────────────────

    /// `llm.provider` must name a configured `llm-providers[].id` (the live config, so a provider
    /// added by a hot-reload is accepted without a restart).
    fn validate_llm_provider(&self, llm: &ClientAgentLlm) -> Result<(), ProviderError> {
        let cfg = self.config.current();
        if let Some(provider) = &llm.provider {
            if !cfg.llm_providers.iter().any(|p| &p.id == provider) {
                return Err(ProviderError::UnknownProvider(provider.clone()));
            }
        }
        if let Some(embed_provider) = &llm.embedding_provider {
            if embed_provider != "none"
                && !cfg.llm_providers.iter().any(|p| &p.id == embed_provider)
            {
                return Err(ProviderError::UnknownProvider(embed_provider.clone()));
            }
        }
        Ok(())
    }

    /// Replace (or, for an empty block, remove) the top-level `llm:` key of the agent's own
    /// config document, keeping every other key.
    fn write_llm_block(&self, workspace: &Path, llm: &ClientAgentLlm) -> Result<(), ProviderError> {
        let mut doc = self.load_document(workspace)?;
        let decl = llm_to_decl(llm);
        upsert_llm_block(&mut doc, Some(&decl));
        self.write_document(workspace, &doc)
    }

    // ── validation ───────────────────────────────────────────────────────────────────────────

    /// Validate a replacement config document with the runtime's own readers: bounded, YAML that
    /// parses to a mapping (or an empty document), a well-formed `capabilities:` mapping, and an
    /// `agents:` block that passes the boot materializer's schema/caps.
    fn validate_config_document(&self, yaml: &str) -> Result<(), ProviderError> {
        if yaml.len() > MAX_AGENT_CONFIG_BYTES {
            return Err(ProviderError::InvalidRequest(
                "agent config too large".into(),
            ));
        }
        let invalid = || ProviderError::InvalidRequest("agent config document".into());
        // Anchor/alias amplification guard + strict `agents:` schema (the lenient whole-doc parse
        // inside is followed by our own strict parse below).
        parse_agents_config_with(Some(yaml.as_bytes()), &self.capabilities)
            .map_err(|_| invalid())?;
        let doc = parse_mapping(yaml.as_bytes()).map_err(|_| invalid())?;
        if let Some(caps) = doc.get(str_value("capabilities")) {
            let caps = caps.as_mapping().ok_or_else(invalid)?;
            for (key, value) in caps {
                let name = key.as_str().ok_or_else(invalid)?;
                if name.is_empty() || name.contains(':') {
                    return Err(invalid());
                }
                match value {
                    Value::Bool(_) => {}
                    Value::Mapping(m) => {
                        if m.keys().any(|k| k.as_str().is_none()) {
                            return Err(invalid());
                        }
                    }
                    _ => return Err(invalid()),
                }
            }
        }
        Ok(())
    }

    /// Guarded recursive removal: only under the workspace root, never the root itself, no `..`,
    /// no symlink in the materialized prefix. An absent path is a successful no-op.
    fn guarded_remove_dir_all(&self, path: &Path) -> Result<(), ProviderError> {
        let invalid = || ProviderError::InvalidRequest("workspace path".into());
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(invalid());
        }
        if !path.starts_with(&self.workspace_root) || path == self.workspace_root {
            return Err(invalid());
        }
        cap_lifecycle::workspace::symlink_check(&self.workspace_root, path)
            .map_err(|_| invalid())?;
        match std::fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(ProviderError::Unavailable("workspace remove".into())),
        }
    }

    fn create_agent_internal(
        &self,
        request: &ClientCreateAgentRequest,
        initial_instructions: Option<&str>,
    ) -> Result<ClientAgentDetail, ProviderError> {
        let _guard = self.mutation.lock().unwrap_or_else(|p| p.into_inner());
        let parent_handle = request
            .parent
            .clone()
            .unwrap_or_else(|| self.handle_of(&self.root_id));
        let parent = self
            .resolve_node(&parent_handle)
            .map_err(|_| ProviderError::NotFound("parent".into()))?;
        if parent.kind == AgentKind::Sub {
            return Err(ProviderError::InvalidRequest("sub parent".into()));
        }
        let handle = self.settle_handle(request)?;
        let _template = self
            .templates
            .resolve(&request.template_ref)
            .map_err(|_| ProviderError::InvalidRequest("template".into()))?;
        if let Some(yaml) = &request.config_yaml {
            self.validate_config_document(yaml)?;
        }
        if let Some(llm) = &request.llm {
            self.validate_llm_provider(llm)?;
        }
        if let Some(name) = &request.display_name {
            validate_display_name(name)
                .map_err(|_| ProviderError::InvalidRequest("display name".into()))?;
        }
        let relative = request
            .workspace_path
            .clone()
            .unwrap_or_else(|| handle.clone());
        let target = parent.workspace_path.join(&relative);
        if self
            .tree
            .snapshot()
            .nodes
            .iter()
            .any(|n| n.workspace_path == target)
            || is_real_dir(&target.join(AGENT_DIR))
        {
            return Err(ProviderError::AlreadyExists("workspace".into()));
        }
        let effective_cap_names: Vec<String> =
            if request.capabilities.is_empty() && request.config_yaml.is_none() {
                let parent_live: Vec<String> = parent
                    .capabilities
                    .iter()
                    .filter(|c| is_whole_capability(&c.params))
                    .map(|c| c.id.as_str().to_string())
                    .collect();
                let allowed = self.persisted_parent_capabilities(&parent_handle, &parent_live);
                default_delegated_capabilities(&allowed, true)
            } else {
                request.capabilities.clone()
            };
        let capabilities: Vec<Capability> = effective_cap_names
            .iter()
            .map(|c| Capability {
                id: CapabilityId::new(c.as_str()),
                params: CapParams::empty(),
            })
            .collect();

        let persisted = self.record_declared_child(
            &parent_handle,
            &handle,
            &request.template_ref,
            &relative,
            &effective_cap_names,
        )?;
        let cfg = SpawnChildConfig {
            handle: Some(handle.clone()),
            parent_id: parent.id.clone(),
            child_id: AgentId(cap_lifecycle::identity::new_agent_id()),
            child_workspace_path: PathBuf::from(&relative),
            capabilities,
            template_ref: Some(request.template_ref.clone()),
            binary: None,
        };
        if let Err(e) = self.spawner.spawn_child(cfg) {
            if persisted {
                let _ = self.remove_declared_child(&handle);
            }
            return Err(map_spawn_err(e));
        }
        let node = self.node(&handle)?;
        if let Some(yaml) = &request.config_yaml {
            self.write_config_text(&node.workspace_path, yaml)?;
            cap_lifecycle::identity::upsert_config_key(
                &node.workspace_path,
                cap_lifecycle::identity::ID_KEY,
                &node.id.0,
            )
            .map_err(|_| ProviderError::Unavailable("agent id write".into()))?;
        }
        if let Some(llm) = &request.llm {
            self.write_llm_block(&node.workspace_path, llm)?;
        }
        if let Some(name) = &request.display_name {
            TopLevelDisplayName::set(&node.workspace_path, name)
                .map_err(|_| ProviderError::Unavailable("display name write".into()))?;
        }
        if let Some(md) = initial_instructions {
            if !md.trim().is_empty() {
                write_agents_document(&node.workspace_path, md)?;
            }
        }
        if let Some(rc) = self.runtime_control.as_ref() {
            let h = self.handle_of(&node.id);
            let colon = (rc.mailbox_resolver)(&node.id.0);
            rc.turn_control
                .register_aliases(&[node.id.0.as_str(), h.as_str(), colon.as_str()]);
        }
        Ok(self.detail(&node))
    }

    // ── caller-scoped Layer 3 lifecycle operations ───────────────────────────────────────────

    pub fn resolve_node(&self, id_or_handle: &str) -> Result<AgentNode, ProviderError> {
        let bare = id_or_handle.strip_prefix("agent:").unwrap_or(id_or_handle);
        self.tree
            .node_by_handle(bare)
            .or_else(|| self.tree.get_node(&AgentId(bare.to_string())))
            .ok_or_else(|| ProviderError::NotFound(format!("agent '{bare}' not found")))
    }

    pub fn is_strict_descendant(&self, ancestor_id: &AgentId, candidate_id: &AgentId) -> bool {
        if ancestor_id == candidate_id {
            return false;
        }
        let snapshot = self.tree.snapshot();
        let mut cur = Some(candidate_id.clone());
        let mut hops = 0usize;
        while let Some(id) = cur {
            if hops > snapshot.nodes.len() {
                return false;
            }
            hops += 1;
            let Some(Some(parent)) = snapshot.parent_of.get(&id) else {
                return false;
            };
            if parent == ancestor_id {
                return true;
            }
            cur = Some(parent.clone());
        }
        false
    }

    pub fn list_children_for_caller(
        &self,
        caller_id: &str,
    ) -> Result<(Vec<ClientAgentDetail>, Vec<ClientAgentTemplate>), ProviderError> {
        let caller = self.resolve_node(caller_id)?;
        let snapshot = self.tree.snapshot();
        let mut descendants: Vec<ClientAgentDetail> = snapshot
            .nodes
            .iter()
            .filter(|n| self.is_strict_descendant(&caller.id, &n.id))
            .map(|n| self.detail(n))
            .collect();
        descendants.sort_by(|a, b| a.agent.agent_id.cmp(&b.agent.agent_id));
        let templates = self.list_templates()?;
        Ok((descendants, templates))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_child_for_caller(
        &self,
        caller_id: &str,
        handle: Option<String>,
        display_name: Option<String>,
        template_ref: Option<String>,
        instructions: Option<String>,
        workspace_path: Option<String>,
        requested_caps: Option<Vec<String>>,
    ) -> Result<CallerSpawnOutcome, ProviderError> {
        let caller = self.resolve_node(caller_id)?;
        if caller.kind == AgentKind::Sub {
            return Err(ProviderError::InvalidRequest(
                "sub-agents cannot spawn child agents".into(),
            ));
        }
        let caller_caps: Vec<String> = caller
            .capabilities
            .iter()
            .filter(|c| is_whole_capability(&c.params))
            .map(|c| c.id.as_str().to_string())
            .collect();
        let (capabilities, omitted_capabilities) =
            settle_delegated_capabilities(&caller_caps, requested_caps, true);
        let req = ClientCreateAgentRequest {
            agent_id: handle,
            parent: Some(self.handle_of(&caller.id)),
            template_ref: template_ref.unwrap_or_else(|| "general-purpose".to_string()),
            workspace_path,
            display_name,
            capabilities,
            config_yaml: None,
            llm: None,
        };
        let detail = self.create_agent_internal(&req, instructions.as_deref())?;
        Ok(CallerSpawnOutcome {
            detail,
            omitted_capabilities,
        })
    }

    pub fn spawn_sub_for_caller(
        &self,
        caller_id: &str,
        template_ref: Option<String>,
        instructions: Option<String>,
        requested_caps: Option<Vec<String>>,
        perchild: Option<&crate::perchild_daemon::PerChildLoopManager>,
    ) -> Result<CallerSpawnOutcome, ProviderError> {
        let _guard = self.mutation.lock().unwrap_or_else(|p| p.into_inner());
        let caller = self.resolve_node(caller_id)?;
        if caller.kind == AgentKind::Sub {
            return Err(ProviderError::InvalidRequest(
                "sub-agents cannot spawn sub-agents".into(),
            ));
        }
        let tpl_name = template_ref.unwrap_or_else(|| "general-purpose".to_string());
        let _template = self
            .templates
            .resolve(&tpl_name)
            .map_err(|_| ProviderError::InvalidRequest("template".into()))?;
        let caller_caps: Vec<String> = caller
            .capabilities
            .iter()
            .filter(|c| is_whole_capability(&c.params))
            .map(|c| c.id.as_str().to_string())
            .collect();
        let (cap_names, omitted_capabilities) =
            settle_delegated_capabilities(&caller_caps, requested_caps, false);
        let capabilities: Vec<Capability> = cap_names
            .iter()
            .map(|c| Capability {
                id: CapabilityId::new(c.as_str()),
                params: CapParams::empty(),
            })
            .collect();
        let sub_id = self
            .spawner
            .spawn_sub(SpawnSubConfig {
                parent_id: caller.id.clone(),
                capabilities,
                template_ref: Some(tpl_name),
            })
            .map_err(map_spawn_err)?;
        let sub_node = self
            .tree
            .get_node(&sub_id)
            .ok_or_else(|| ProviderError::NotFound("sub-agent".into()))?;
        if let Some(md) = instructions.as_deref() {
            if !md.trim().is_empty() {
                write_agents_document(&sub_node.workspace_path, md)?;
            }
        }
        if let Some(mgr) = perchild {
            mgr.on_child_spawned(&caller.id, &sub_id, &sub_node.workspace_path);
        }
        Ok(CallerSpawnOutcome {
            detail: self.detail(&sub_node),
            omitted_capabilities,
        })
    }

    pub fn update_descendant_for_caller(
        &self,
        caller_id: &str,
        target_id_or_handle: &str,
        instructions: Option<String>,
        display_name: Option<String>,
    ) -> Result<ClientAgentDetail, ProviderError> {
        if instructions.is_none() && display_name.is_none() {
            return Err(ProviderError::InvalidRequest(
                "at least one of instructions or display_name is required".into(),
            ));
        }
        let _guard = self.mutation.lock().unwrap_or_else(|p| p.into_inner());
        let caller = self.resolve_node(caller_id)?;
        let target = self.resolve_node(target_id_or_handle)?;
        if !self.is_strict_descendant(&caller.id, &target.id) {
            return Err(ProviderError::InvalidState(
                "target is not a descendant of caller".into(),
            ));
        }
        if let Some(name) = &display_name {
            validate_display_name(name)
                .map_err(|_| ProviderError::InvalidRequest("display name".into()))?;
            TopLevelDisplayName::set(&target.workspace_path, name)
                .map_err(|_| ProviderError::Unavailable("display name write".into()))?;
        }
        if let Some(md) = &instructions {
            write_agents_document(&target.workspace_path, md)?;
        }
        Ok(self.detail(&target))
    }

    pub fn terminate_descendant_for_caller(
        &self,
        caller_id: &str,
        target_id_or_handle: &str,
        remove_workspace: bool,
    ) -> Result<ClientAgentDeleteResult, ProviderError> {
        let caller = self.resolve_node(caller_id)?;
        let target = self.resolve_node(target_id_or_handle)?;
        if !self.is_strict_descendant(&caller.id, &target.id) {
            return Err(ProviderError::InvalidState(
                "target is not a descendant of caller".into(),
            ));
        }
        let target_handle = self.handle_of(&target.id);
        self.delete_agent(
            &target_handle,
            &ClientDeleteAgentRequest { remove_workspace },
        )
    }

    fn execute_stop_node(
        &self,
        node: &AgentNode,
        request: &ClientStopAgentRequest,
    ) -> Result<ClientAgentControlResult, ProviderError> {
        if node.status == AgentStatus::Terminated {
            return Err(ProviderError::InvalidState("terminated".into()));
        }
        let Some(rc) = self.runtime_control.as_ref() else {
            return Err(ProviderError::Unavailable("agent-control".into()));
        };
        let reason = request.reason.as_deref().unwrap_or("operator_stop");
        let stopped_turn_id =
            rc.turn_control
                .cancel_active_turn(&node.id.0, request.turn_id.as_deref(), reason);
        if request.turn_id.is_none() || stopped_turn_id.is_some() {
            if let Some(reaper) = rc.stream_reaper.as_ref() {
                reaper.cancel_agent_streams(&node.id.0);
            }
        }
        let mut drained_messages: u32 = 0;
        if request.drain_queue {
            let key = (rc.mailbox_resolver)(&node.id.0);
            if let Some(mb) = rc.mailbox_store.get(&key) {
                let mut budget = mb.depth().saturating_add(16);
                while budget > 0 {
                    budget -= 1;
                    let popped = match mb.poll_turn() {
                        Ok(Some(_)) => true,
                        _ => mb.poll().is_some(),
                    };
                    if popped {
                        drained_messages = drained_messages.saturating_add(1);
                    } else {
                        break;
                    }
                }
            }
        }
        let fresh = self.tree.get_node(&node.id).unwrap_or_else(|| node.clone());
        let handle = self.handle_of(&fresh.id);
        let (mut activity_state, _) = self.project_activity(&fresh, &handle);
        if stopped_turn_id.is_some() && activity_state == ClientAgentActivityState::Working {
            activity_state = ClientAgentActivityState::Idle;
        }
        Ok(ClientAgentControlResult {
            agent_id: handle,
            activity_state,
            stopped_turn_id,
            drained_messages,
        })
    }

    fn execute_pause_node(
        &self,
        node: &AgentNode,
        request: &ClientAgentControlRequest,
    ) -> Result<ClientAgentControlResult, ProviderError> {
        if node.status == AgentStatus::Terminated {
            return Err(ProviderError::InvalidState("terminated".into()));
        }
        let Some(rc) = self.runtime_control.as_ref() else {
            return Err(ProviderError::Unavailable("agent-control".into()));
        };
        let reason = request.reason.as_deref().unwrap_or("operator_pause");
        rc.turn_control.set_agent_paused(&node.id.0, true);
        let stopped_turn_id = rc.turn_control.cancel_active_turn(&node.id.0, None, reason);
        if let Some(reaper) = rc.stream_reaper.as_ref() {
            reaper.cancel_agent_streams(&node.id.0);
        }
        if node.status == AgentStatus::Active {
            let _ = self.tree.set_status(&node.id, AgentStatus::Paused);
        }
        Ok(ClientAgentControlResult {
            agent_id: self.handle_of(&node.id),
            activity_state: ClientAgentActivityState::Paused,
            stopped_turn_id,
            drained_messages: 0,
        })
    }

    fn execute_resume_node(
        &self,
        node: &AgentNode,
        _request: &ClientAgentControlRequest,
    ) -> Result<ClientAgentControlResult, ProviderError> {
        if node.status == AgentStatus::Terminated {
            return Err(ProviderError::InvalidState("terminated".into()));
        }
        let Some(rc) = self.runtime_control.as_ref() else {
            return Err(ProviderError::Unavailable("agent-control".into()));
        };
        rc.turn_control.set_agent_paused(&node.id.0, false);
        if node.status == AgentStatus::Paused {
            let _ = self.tree.set_status(&node.id, AgentStatus::Active);
        }
        let fresh = self.tree.get_node(&node.id).unwrap_or_else(|| node.clone());
        let handle = self.handle_of(&fresh.id);
        let (activity_state, _) = self.project_activity(&fresh, &handle);
        Ok(ClientAgentControlResult {
            agent_id: handle,
            activity_state,
            stopped_turn_id: None,
            drained_messages: 0,
        })
    }

    /// Host/bridge entry accepting a handle, immutable UUID, or `agent:<handle>`.
    pub fn control_agent_any(
        &self,
        id_or_handle: &str,
        action: AgentControlAction,
        reason: Option<&str>,
    ) -> Result<ClientAgentControlResult, ProviderError> {
        let node = self.resolve_node(id_or_handle)?;
        let reason_owned = reason.map(str::to_string);
        match action {
            AgentControlAction::Stop => self.execute_stop_node(
                &node,
                &ClientStopAgentRequest {
                    turn_id: None,
                    drain_queue: false,
                    reason: reason_owned,
                },
            ),
            AgentControlAction::Pause => self.execute_pause_node(
                &node,
                &ClientAgentControlRequest {
                    reason: reason_owned,
                },
            ),
            AgentControlAction::Resume => self.execute_resume_node(
                &node,
                &ClientAgentControlRequest {
                    reason: reason_owned,
                },
            ),
        }
    }
}

impl AgentAdminProvider for AgentAdminAdapter {
    fn list_agents(&self) -> Result<Vec<ClientAgentSummary>, ProviderError> {
        let snapshot = self.tree.snapshot();
        let mut agents: Vec<ClientAgentSummary> =
            snapshot.nodes.iter().map(|n| self.summary(n)).collect();
        // Root first, then by id — a stable order for clients.
        agents.sort_by(|a, b| {
            (a.parent.is_some(), a.agent_id.as_str())
                .cmp(&(b.parent.is_some(), b.agent_id.as_str()))
        });
        Ok(agents)
    }

    fn get_agent(&self, agent_id: &str) -> Result<ClientAgentDetail, ProviderError> {
        let node = self.node(agent_id)?;
        Ok(self.detail(&node))
    }

    fn create_agent(
        &self,
        request: &ClientCreateAgentRequest,
    ) -> Result<ClientAgentDetail, ProviderError> {
        self.create_agent_internal(request, None)
    }

    fn update_agent(
        &self,
        agent_id: &str,
        request: &ClientUpdateAgentRequest,
    ) -> Result<ClientAgentDetail, ProviderError> {
        let _guard = self.mutation.lock().unwrap_or_else(|p| p.into_inner());
        let node = self.node(agent_id)?;
        // Validate the llm block FIRST so a refused provider id leaves nothing half-applied.
        if let Some(llm) = &request.llm {
            self.validate_llm_provider(llm)?;
        }
        if let Some(yaml) = &request.config_yaml {
            self.validate_config_document(yaml)?;
            let replacement = parse_mapping(yaml.as_bytes())
                .map_err(|_| ProviderError::InvalidRequest("agent config document".into()))?;
            let existing = self.load_document(&node.workspace_path)?;
            let mut merged = replacement;
            let mut carried = false;
            // Carry the declared hierarchy over: a capabilities edit never drops it.
            if !merged.contains_key(str_value("agents")) {
                if let Some(agents) = existing.get(str_value("agents")) {
                    merged.insert(str_value("agents"), agents.clone());
                    carried = true;
                }
            }
            // Carry the identity keys over: a document written without them (an older client,
            // or a client editing a document read before they were set) never silently renames
            // the agent — and never detaches it from its immutable id. A `display_name` /
            // `handle` in the same request wins below.
            for key in [
                DISPLAY_NAME_KEY,
                cap_lifecycle::identity::ID_KEY,
                crate::agent_config::HANDLE_KEY,
            ] {
                if !merged.contains_key(str_value(key)) {
                    if let Some(value) = existing.get(str_value(key)) {
                        merged.insert(str_value(key), value.clone());
                        carried = true;
                    }
                }
            }
            // The id is never client-writable: whatever the document says, the node's id wins.
            if merged.get(str_value(cap_lifecycle::identity::ID_KEY))
                != Some(&str_value(&node.id.0))
            {
                merged.insert(
                    str_value(cap_lifecycle::identity::ID_KEY),
                    str_value(&node.id.0),
                );
                carried = true;
            }
            if carried {
                self.write_document(&node.workspace_path, &merged)?;
            } else {
                if node.kind == AgentKind::Root {
                    // A root document defines the next boot's root capability set AND (when
                    // it carries `agents`) the hierarchy: keep them consistent, fail closed.
                    check_hierarchy_capabilities_with(yaml, &self.capabilities)?;
                }
                self.write_config_text(&node.workspace_path, yaml)?
            }
        }
        if let Some(name) = &request.display_name {
            validate_display_name(name)
                .map_err(|_| ProviderError::InvalidRequest("display name".into()))?;
            TopLevelDisplayName::set(&node.workspace_path, name)
                .map_err(|_| ProviderError::Unavailable("display name write".into()))?;
        }
        if let Some(new_handle) = &request.handle {
            // A rename moves ONLY the handle: the id (and every store keyed by it) stays. The
            // declaration alias follows so the next boot re-materializes under the new name.
            let current = self.handle_of(&node.id);
            if new_handle != &current {
                if self.tree.node_by_handle(new_handle).is_some() {
                    return Err(ProviderError::AlreadyExists("agent id".into()));
                }
                match node.kind {
                    AgentKind::Root => {
                        cap_lifecycle::identity::upsert_config_key(
                            &node.workspace_path,
                            crate::agent_config::HANDLE_KEY,
                            new_handle,
                        )
                        .map_err(|_| ProviderError::Unavailable("handle write".into()))?;
                    }
                    AgentKind::Child => {
                        self.rename_declared_child(&current, new_handle)?;
                    }
                    AgentKind::Sub => {
                        return Err(ProviderError::InvalidRequest("handle on sub".into()));
                    }
                }
                self.tree
                    .set_handle(&node.id, new_handle)
                    .map_err(map_spawn_err)?;
                if let Some(rc) = self.runtime_control.as_ref() {
                    let colon = format!("agent:{new_handle}");
                    rc.turn_control.register_aliases(&[
                        node.id.0.as_str(),
                        new_handle.as_str(),
                        colon.as_str(),
                    ]);
                }
            }
        }
        if let Some(capabilities) = &request.capabilities {
            // The persisted capability list is a CHILD-declaration concept: the root's operative
            // set is its own config document, and a Sub is never declared.
            if node.kind != AgentKind::Child {
                return Err(ProviderError::InvalidRequest(
                    "capabilities on non-child".into(),
                ));
            }
            let parent_id = node
                .parent
                .clone()
                .ok_or_else(|| ProviderError::InvalidRequest("orphan agent".into()))?;
            // `node.parent` is a tree ID (not a handle): look it up directly.
            let parent = self
                .tree
                .get_node(&parent_id)
                .ok_or_else(|| ProviderError::NotFound("agent".into()))?;
            let requested: Vec<Capability> = capabilities
                .iter()
                .map(|c| Capability {
                    id: CapabilityId::new(c.as_str()),
                    params: CapParams::empty(),
                })
                .collect();
            EffectiveSubsetGate::new(self.capabilities.clone())
                .check(&parent.capabilities, &requested)
                .map_err(|_| ProviderError::InvalidRequest("capability subset".into()))?;
            if !self.set_declared_capabilities(&self.handle_of(&node.id), capabilities)? {
                return Err(ProviderError::InvalidRequest("agent not declared".into()));
            }
        }
        if let Some(llm) = &request.llm {
            // Whole-block replacement of the agent's OWN document's `llm:` key (root included);
            // `{}` clears it. Applies at the next LLM call (mtime-tracked), no restart.
            self.write_llm_block(&node.workspace_path, llm)?;
        }
        Ok(self.detail(&node))
    }

    fn delete_agent(
        &self,
        agent_id: &str,
        request: &ClientDeleteAgentRequest,
    ) -> Result<ClientAgentDeleteResult, ProviderError> {
        let _guard = self.mutation.lock().unwrap_or_else(|p| p.into_inner());
        let node = self.node(agent_id)?;
        if node.kind == AgentKind::Root {
            return Err(ProviderError::InvalidRequest("root agent".into()));
        }
        let parent = node
            .parent
            .clone()
            .ok_or_else(|| ProviderError::InvalidRequest("orphan agent".into()))?;
        // The removal set BEFORE the cascade (post-order: descendants first, the target last).
        let snapshot = self.tree.snapshot();
        let mut order: Vec<AgentId> = Vec::new();
        let mut stack = vec![(node.id.clone(), false)];
        while let Some((id, expanded)) = stack.pop() {
            if expanded {
                order.push(id);
                continue;
            }
            stack.push((id.clone(), true));
            for child in snapshot.children_of.get(&id).into_iter().flatten() {
                stack.push((child.clone(), false));
            }
        }
        let removed_nodes: Vec<AgentNode> = order
            .iter()
            .filter_map(|id| snapshot.nodes.iter().find(|n| &n.id == id).cloned())
            .collect();

        // De-register first (rolled back if the cascade fails); then the MODULE-005 cascade
        // (which speaks tree IDS, not handles).
        let removed_handles: Vec<String> = order.iter().map(|id| snapshot.handle_of(id)).collect();
        let parent_handle = self.handle_of(&parent);
        let declaration = self.remove_declared_child(agent_id)?;
        if let Err(e) = self.terminator.terminate_child(&parent.0, &node.id.0) {
            if let Some(decl) = declaration {
                let _ = self.restore_declared_child(&parent_handle, decl);
            }
            return Err(map_lifecycle_err(e));
        }
        // Territory cleanup: a Child directory stays (its content is the user's) but stops being
        // agent-managed — the `.agent/` marker is removed. Sub workspaces were removed by the
        // cascade. With `remove_workspace`, the target's whole directory (which contains every
        // descendant territory) is removed.
        //
        // MODULE-010 D4: the cascade handed each removed agent's task history to its parent. One
        // whose history is still in place — its archive failed, which the archiver logged —
        // keeps it: a Child keeps its `.agent/`, and with `remove_workspace` the target's
        // directory stays too (the result says `workspace_removed: false`).
        let unarchived: Vec<&AgentNode> = removed_nodes
            .iter()
            .filter(|n| cap_lifecycle::task_history_left(&n.workspace_path))
            .collect();
        let mut workspace_removed = false;
        if request.remove_workspace && unarchived.is_empty() {
            self.guarded_remove_dir_all(&node.workspace_path)?;
            workspace_removed = true;
        } else {
            for removed in removed_nodes.iter().filter(|n| n.kind == AgentKind::Child) {
                if unarchived.iter().any(|kept| kept.id == removed.id) {
                    continue;
                }
                self.guarded_remove_dir_all(&removed.workspace_path.join(AGENT_DIR))?;
            }
        }
        Ok(ClientAgentDeleteResult {
            agent_id: agent_id.to_string(),
            removed_agent_ids: order
                .iter()
                .zip(removed_handles)
                .filter(|(id, _)| !self.tree.contains(id))
                .map(|(_, handle)| handle)
                .collect(),
            workspace_removed,
        })
    }

    fn list_templates(&self) -> Result<Vec<ClientAgentTemplate>, ProviderError> {
        let mut names = self.templates.list();
        names.sort();
        names.dedup();
        Ok(names
            .into_iter()
            .map(|name| {
                let description = self
                    .templates
                    .resolve(&name)
                    .ok()
                    .and_then(|t| manifest_description(&t.manifest_yaml));
                ClientAgentTemplate {
                    template_ref: name,
                    description,
                }
            })
            .collect())
    }

    fn admits_capability_name(&self, name: &str) -> bool {
        self.capabilities.is_extension(name)
    }

    fn get_agents_md(&self, agent_id: &str) -> Result<ClientAgentsMd, ProviderError> {
        let node = self.node(agent_id)?;
        Ok(ClientAgentsMd {
            agent_id: self.handle_of(&node.id),
            content: read_agents_document(&node.workspace_path)?,
        })
    }

    fn set_agents_md(
        &self,
        agent_id: &str,
        request: &ClientSetAgentsMdRequest,
    ) -> Result<ClientAgentsMd, ProviderError> {
        let _guard = self.mutation.lock().unwrap_or_else(|p| p.into_inner());
        let node = self.node(agent_id)?;
        write_agents_document(&node.workspace_path, &request.content)?;
        Ok(ClientAgentsMd {
            agent_id: self.handle_of(&node.id),
            content: read_agents_document(&node.workspace_path)?,
        })
    }

    fn stop_agent(
        &self,
        agent_id: &str,
        request: &ClientStopAgentRequest,
    ) -> Result<ClientAgentControlResult, ProviderError> {
        let node = self.node(agent_id)?;
        self.execute_stop_node(&node, request)
    }

    fn pause_agent(
        &self,
        agent_id: &str,
        request: &ClientAgentControlRequest,
    ) -> Result<ClientAgentControlResult, ProviderError> {
        let node = self.node(agent_id)?;
        self.execute_pause_node(&node, request)
    }

    fn resume_agent(
        &self,
        agent_id: &str,
        request: &ClientAgentControlRequest,
    ) -> Result<ClientAgentControlResult, ProviderError> {
        let node = self.node(agent_id)?;
        self.execute_resume_node(&node, request)
    }
}

// ── production terminate controller ──────────────────────────────────────────────────────────

/// Bare-tree-id → served mailbox key (e.g. `root` → `agent:root`, `b` → `agent:b`).
pub type MailboxKeyResolver = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// Whether a terminate of the agent with a bare tree id may empty the mailbox under a colon
/// key: the key is that agent's own or no one's
/// ([`crate::perchild_daemon::PerChildLoopManager::may_flush`]). Called `(bare, key)`.
pub type MailboxFlushCheck = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

/// Colon-aware `MailboxCascade`: the terminate cascade hands BARE tree ids, but served mailboxes
/// are colon-keyed, so both the flush and the parent notice resolve through the daemon's key
/// resolver (the cap-lifecycle `MailboxFlushCascade` would probe a bare key that never exists).
pub struct ColonMailboxCascade {
    store: Arc<MailboxStore>,
    resolver: MailboxKeyResolver,
    flush_check: Option<MailboxFlushCheck>,
}

impl ColonMailboxCascade {
    pub fn new(store: Arc<MailboxStore>, resolver: MailboxKeyResolver) -> Self {
        Self {
            store,
            resolver,
            flush_check: None,
        }
    }

    /// Flush only a key `check` finds the terminated agent's own or no one's. The key the
    /// agent's handle resolves to can be another agent's: the root's, for a child whose id
    /// maps onto it, or that of a child served under it and renamed since, which keeps its
    /// colon id while its loop runs.
    pub fn with_flush_check(mut self, check: MailboxFlushCheck) -> Self {
        self.flush_check = Some(check);
        self
    }
}

impl MailboxCascade for ColonMailboxCascade {
    fn flush_mailbox(&self, agent_id: &str) -> Result<(), LifecycleError> {
        let key = (self.resolver)(agent_id);
        if self
            .flush_check
            .as_ref()
            .is_some_and(|may_flush| !may_flush(agent_id, &key))
        {
            return Ok(());
        }
        if let Some(mb) = self.store.get(&key) {
            mb.unfreeze();
            let mut budget = mb.depth().saturating_add(8);
            while budget > 0 && mb.poll().is_some() {
                budget -= 1;
            }
        }
        Ok(())
    }

    fn notify_parent_crash(
        &self,
        parent_id: &str,
        child_id: &str,
        reason: &str,
    ) -> Result<(), LifecycleError> {
        let key = (self.resolver)(parent_id);
        let mb = self.store.get_or_create(&key).map_err(|e| {
            LifecycleError::CascadePartial(format!("get parent mailbox {key}: {e:?}"))
        })?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let payload = serde_json::json!({
            "event": "component.terminated",
            "child": child_id,
            "reason": reason,
        })
        .to_string()
        .into_bytes();
        let msg = Message {
            id: format!("sys-crash:{child_id}:{nanos}"),
            kind: MessageKind::System,
            from: "system".to_string(),
            to: key.clone(),
            payload,
            context: None,
            timestamp: std::time::SystemTime::now(),
            origin: None,
        };
        mb.deliver(msg).map_err(|e| {
            LifecycleError::CascadePartial(format!("deliver crash notice to {key}: {e:?}"))
        })
    }
}

/// Compose the production `DefaultTerminateController` the agents family drives: real grant
/// revoke, colon-aware mailbox flush, synchronous run cancel, containment-guarded Sub workspace
/// removal, memory archiving, and (when the per-child manager exists) the serve-loop cascade
/// and the flush check that keeps the flush to the terminated agent's own mailbox.
#[allow(clippy::too_many_arguments)]
pub fn build_agent_terminate_controller(
    tree: AgentTreeStore,
    grant_store: Arc<GrantStore>,
    mailbox_store: Arc<MailboxStore>,
    run_manager: Arc<RunManager>,
    workspace_root: PathBuf,
    resolver: MailboxKeyResolver,
    loop_cascade: Option<Arc<dyn LoopCascade>>,
    flush_check: Option<MailboxFlushCheck>,
) -> DefaultTerminateController {
    build_agent_terminate_controller_with_executions(
        tree,
        grant_store,
        mailbox_store,
        run_manager,
        workspace_root,
        resolver,
        loop_cascade,
        flush_check,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_agent_terminate_controller_with_executions(
    tree: AgentTreeStore,
    grant_store: Arc<GrantStore>,
    mailbox_store: Arc<MailboxStore>,
    run_manager: Arc<RunManager>,
    workspace_root: PathBuf,
    resolver: MailboxKeyResolver,
    loop_cascade: Option<Arc<dyn LoopCascade>>,
    flush_check: Option<MailboxFlushCheck>,
    execution_cascade: Option<Arc<cap_lifecycle::ExecutionTerminateCascade>>,
) -> DefaultTerminateController {
    let mut mailboxes = ColonMailboxCascade::new(mailbox_store, resolver);
    if let Some(check) = flush_check {
        mailboxes = mailboxes.with_flush_check(check);
    }
    let mut run_cascade = RunManagerCascade::new(run_manager);
    if let Some(exec) = execution_cascade {
        run_cascade = run_cascade.with_execution_cascade(exec);
    }
    let mut controller = DefaultTerminateController::new(
        tree,
        Arc::new(GrantRevokeCascade::new(grant_store)),
        Arc::new(mailboxes),
        Arc::new(run_cascade),
        Arc::new(FsWorkspaceCleanup::new(workspace_root)),
    )
    .with_memory_archiver(Arc::new(AdoptingArchiver(FsMemoryArchiver::new())));
    if let Some(cascade) = loop_cascade {
        controller = controller.with_loop_cascade(cascade);
    }
    controller
}

/// MODULE-010 D4 — the history archiver of the daemon's terminate cascade: the Client API
/// delete's, and a pack workflow's when it undoes a spawn. Before it moves an agent's task
/// history to its parent, the task directories an older release kept in `.agent/memory/tasks/`
/// move to `.agent/tasks/active/` (`cap_memory::turn_log::adopt_legacy_tasks`), as the daemon's
/// wiring of the agent does. So an agent that never ran on this release — parked, or failing to
/// load — is archived whole. What cannot move stays, and the delete keeps it
/// (`cap_lifecycle::task_history_left`).
struct AdoptingArchiver(FsMemoryArchiver);

impl MemoryArchiver for AdoptingArchiver {
    fn archive_sub_memory(
        &self,
        sub_id: &str,
        sub_workspace: &std::path::Path,
        parent_workspace: &std::path::Path,
    ) -> Result<(), LifecycleError> {
        self.0
            .archive_sub_memory(sub_id, sub_workspace, parent_workspace)
    }

    fn archive_agent_tasks(
        &self,
        agent_id: &str,
        agent_workspace: &std::path::Path,
        parent_workspace: &std::path::Path,
    ) -> Result<(), LifecycleError> {
        cap_memory::turn_log::adopt_legacy_tasks(agent_workspace);
        self.0
            .archive_agent_tasks(agent_id, agent_workspace, parent_workspace)
    }
}

/// Late-install the agents provider into an already-bound `Arc<ClientApi>`.
pub fn install_agent_admin(api: &ClientApi, adapter: Arc<AgentAdminAdapter>) {
    api.install_agent_provider(adapter);
}

// ── helpers ──────────────────────────────────────────────────────────────────────────────────

fn default_delegated_capabilities(caller_caps: &[String], allow_memory: bool) -> Vec<String> {
    let mut out = Vec::new();
    for cap in caller_caps {
        if matches!(cap.as_str(), "lifecycle" | "grant" | "contractors") {
            continue;
        }
        if !allow_memory && cap == "memory" {
            continue;
        }
        if !out.iter().any(|c| c == cap) {
            out.push(cap.clone());
        }
    }
    out
}

fn settle_delegated_capabilities(
    caller_caps: &[String],
    requested: Option<Vec<String>>,
    allow_memory: bool,
) -> (Vec<String>, Vec<String>) {
    match requested {
        Some(list) => {
            let mut granted = Vec::new();
            let mut omitted = Vec::new();
            for item in list {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let held = caller_caps.iter().any(|c| c == trimmed);
                let permitted = held && (allow_memory || trimmed != "memory");
                if permitted {
                    if !granted.iter().any(|c| c == trimmed) {
                        granted.push(trimmed.to_string());
                    }
                } else if !omitted.iter().any(|c| c == trimmed) {
                    omitted.push(trimmed.to_string());
                }
            }
            if granted.is_empty() && !omitted.is_empty() {
                granted = default_delegated_capabilities(caller_caps, allow_memory);
            } else if caller_caps.iter().any(|c| c == "llm") && !granted.iter().any(|c| c == "llm")
            {
                granted.push("llm".to_string());
            }
            (granted, omitted)
        }
        None => (
            default_delegated_capabilities(caller_caps, allow_memory),
            Vec::new(),
        ),
    }
}

fn kind_name(kind: &AgentKind) -> &'static str {
    match kind {
        AgentKind::Root => "root",
        AgentKind::Child => "child",
        AgentKind::Sub => "sub",
    }
}

fn status_name(status: &AgentStatus) -> &'static str {
    match status {
        AgentStatus::Active => "active",
        AgentStatus::Paused => "paused",
        AgentStatus::Terminated => "terminated",
        AgentStatus::Failed => "failed",
    }
}

fn map_spawn_err(e: SpawnError) -> ProviderError {
    match e {
        SpawnError::AlreadyExists(_) => ProviderError::AlreadyExists("agent".into()),
        SpawnError::ParentNotFound(_) => ProviderError::NotFound("parent".into()),
        SpawnError::InvalidConfig(_)
        | SpawnError::PathTraversal(_)
        | SpawnError::SubsetViolation(_) => ProviderError::InvalidRequest("spawn".into()),
        SpawnError::TreeStateInvalid(_) => ProviderError::InvalidState("tree".into()),
        SpawnError::WorkspaceIoFailure(_) => ProviderError::Unavailable("workspace".into()),
    }
}

fn map_lifecycle_err(e: LifecycleError) -> ProviderError {
    match e {
        LifecycleError::NotFound(_) => ProviderError::NotFound("agent".into()),
        LifecycleError::PermissionDenied(_) => ProviderError::InvalidState("terminate".into()),
        LifecycleError::InvalidTarget(_) | LifecycleError::RollbackGate(_) => {
            ProviderError::InvalidRequest("terminate".into())
        }
        LifecycleError::IoFailure(_) | LifecycleError::CascadePartial(_) => {
            ProviderError::Unavailable("terminate".into())
        }
    }
}

fn str_value(s: &str) -> Value {
    Value::String(s.to_string())
}

fn capabilities_value(capabilities: &[String]) -> Value {
    Value::Sequence(capabilities.iter().map(|c| str_value(c)).collect())
}

/// [`check_hierarchy_capabilities_with`] under the KNOWN capability names only.
#[cfg(test)]
fn check_hierarchy_capabilities(root_document: &str) -> Result<(), ProviderError> {
    check_hierarchy_capabilities_with(root_document, &EffectiveCapabilities::default())
}

/// The next boot materializes every declared child with its `capabilities:` and subset-gates
/// them against the parent node (the root's node set is the root document's active
/// capabilities). A root document whose hierarchy violates that would abort the next daemon
/// start, so every write of the root document is checked here first (fail-closed →
/// `invalid_request`). Whole-capability ids only, so containment is the exact gate.
/// `capabilities` adds the extension capability names this composition admits.
fn check_hierarchy_capabilities_with(
    root_document: &str,
    capabilities: &EffectiveCapabilities,
) -> Result<(), ProviderError> {
    let bytes = root_document.as_bytes();
    let decls = parse_agents_config_with(Some(bytes), capabilities)
        .map_err(|_| ProviderError::InvalidRequest("declared hierarchy".into()))?;
    let root_caps: Vec<String> =
        crate::agent_config::active_capabilities_with(Some(bytes), capabilities)
            .into_iter()
            .map(|c| c.capability.as_str().to_string())
            .collect();
    fn covered(parent: &[String], decls: &[AgentDecl]) -> bool {
        decls.iter().all(|d| {
            d.capabilities.iter().all(|c| parent.contains(c))
                && covered(&d.capabilities, &d.children)
        })
    }
    if covered(&root_caps, &decls) {
        Ok(())
    } else {
        Err(ProviderError::InvalidRequest(
            "declared capabilities exceed the parent's".into(),
        ))
    }
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
}

/// Parse a config document into its top-level mapping (an empty document is an empty mapping).
fn parse_mapping(bytes: &[u8]) -> Result<Mapping, ()> {
    match serde_yml::from_slice::<Value>(bytes).map_err(|_| ())? {
        Value::Mapping(m) => Ok(m),
        Value::Null => Ok(Mapping::new()),
        _ => Err(()),
    }
}

/// Verbatim `.agent/AGENTS.md`. `Ok(None)` when the file is absent. A symlink (or any other
/// non-regular file) is refused and never followed, so a planted link cannot leak or receive
/// the replacement bytes.
fn read_agents_document(workspace: &Path) -> Result<Option<String>, ProviderError> {
    let path = workspace.join(AGENT_DIR).join(AGENTS_MD_FILE);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ProviderError::Unavailable("agents.md unreadable".into())),
    };
    if !meta.file_type().is_file() {
        return Err(ProviderError::InvalidRequest("agents.md".into()));
    }
    if meta.len() > MAX_AGENTS_MD_BYTES as u64 {
        return Err(ProviderError::TooLarge("agents.md".into()));
    }
    let bytes = std::fs::read(&path)
        .map_err(|_| ProviderError::Unavailable("agents.md unreadable".into()))?;
    if bytes.len() > MAX_AGENTS_MD_BYTES {
        return Err(ProviderError::TooLarge("agents.md".into()));
    }
    let text =
        String::from_utf8(bytes).map_err(|_| ProviderError::InvalidRequest("agents.md".into()))?;
    Ok(Some(text))
}

/// Replace `.agent/AGENTS.md`. The parent `.agent/` directory must be a real directory, and an
/// existing `AGENTS.md` must already be a regular file (a symlink is not replaced and not followed).
fn write_agents_document(workspace: &Path, content: &str) -> Result<(), ProviderError> {
    if content.len() > MAX_AGENTS_MD_BYTES {
        return Err(ProviderError::TooLarge("agents.md".into()));
    }
    if content.contains('\0') {
        return Err(ProviderError::InvalidRequest("agents.md".into()));
    }
    let agent_dir = workspace.join(AGENT_DIR);
    if !is_real_dir(&agent_dir) {
        return Err(ProviderError::Unavailable("agent dir missing".into()));
    }
    let path = agent_dir.join(AGENTS_MD_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if !meta.file_type().is_file() {
            return Err(ProviderError::InvalidRequest("agents.md".into()));
        }
    }
    atomic_write(&path, content.as_bytes())
        .map_err(|_| ProviderError::Unavailable("agents.md write".into()))
}

/// The verbatim config document under `workspace`, when present, readable, and within bound.
fn read_config_document(workspace: &Path) -> Option<String> {
    let bytes = read_agent_yaml(workspace)?;
    if bytes.len() > MAX_AGENT_CONFIG_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn decl_sequence_mut(doc: &mut Mapping) -> &mut Vec<Value> {
    let key = str_value("agents");
    if !matches!(doc.get(&key), Some(Value::Sequence(_))) {
        doc.insert(key.clone(), Value::Sequence(Vec::new()));
    }
    match doc.get_mut(&key) {
        Some(Value::Sequence(seq)) => seq,
        _ => unreachable!("agents sequence was just ensured"),
    }
}

fn children_sequence_mut(decl: &mut Mapping) -> &mut Vec<Value> {
    let key = str_value("children");
    if !matches!(decl.get(&key), Some(Value::Sequence(_))) {
        decl.insert(key.clone(), Value::Sequence(Vec::new()));
    }
    match decl.get_mut(&key) {
        Some(Value::Sequence(seq)) => seq,
        _ => unreachable!("children sequence was just ensured"),
    }
}

fn decl_alias(value: &Value) -> Option<&str> {
    value
        .as_mapping()?
        .get(str_value("alias"))
        .and_then(Value::as_str)
}

fn find_decl_mut<'a>(seq: &'a mut Vec<Value>, alias: &str) -> Option<&'a mut Mapping> {
    for value in seq.iter_mut() {
        if decl_alias(value) == Some(alias) {
            return value.as_mapping_mut();
        }
        if let Some(Value::Sequence(children)) = value
            .as_mapping_mut()
            .and_then(|m| m.get_mut(str_value("children")))
        {
            if let Some(found) = find_decl_mut(children, alias) {
                return Some(found);
            }
        }
    }
    None
}

fn remove_decl(seq: &mut Vec<Value>, alias: &str) -> Option<Value> {
    if let Some(i) = seq.iter().position(|v| decl_alias(v) == Some(alias)) {
        return Some(seq.remove(i));
    }
    for value in seq.iter_mut() {
        if let Some(Value::Sequence(children)) = value
            .as_mapping_mut()
            .and_then(|m| m.get_mut(str_value("children")))
        {
            if let Some(removed) = remove_decl(children, alias) {
                return Some(removed);
            }
        }
    }
    None
}

fn manifest_description(manifest_yaml: &str) -> Option<String> {
    let doc = parse_mapping(manifest_yaml.as_bytes()).ok()?;
    doc.get(str_value("description"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn llm_to_decl(llm: &ClientAgentLlm) -> AgentLlmDecl {
    AgentLlmDecl {
        provider: llm.provider.clone(),
        model: llm.model.clone(),
        constraint: llm.constraint.clone(),
        embedding_provider: llm.embedding_provider.clone(),
    }
}

fn decl_to_llm(decl: &AgentLlmDecl) -> ClientAgentLlm {
    ClientAgentLlm {
        provider: decl.provider.clone(),
        model: decl.model.clone(),
        constraint: decl.constraint.clone(),
        embedding_provider: decl.embedding_provider.clone(),
    }
}

/// The typed `llm:` view of a document: present and well-formed → `Some`; absent, empty, or
/// malformed → `None` (the verbatim text still carries it).
fn project_llm(yaml: &str) -> Option<ClientAgentLlm> {
    parse_agent_llm_config(Some(yaml.as_bytes()))
        .ok()
        .flatten()
        .map(|decl| decl_to_llm(&decl))
}

fn declared_child(decl: &AgentDecl) -> ClientAgentDeclaredChild {
    ClientAgentDeclaredChild {
        alias: decl.alias.clone(),
        template: decl.template.clone(),
        target_path: decl
            .target_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
        capabilities: decl.capabilities.clone(),
        children: decl.children.iter().map(declared_child).collect(),
    }
}

/// Typed projection of a config document: the `capabilities:` mapping (bool / mapping forms, the
/// same shapes the L0 gate + cap-grant compiler read) and the `agents:` hierarchy. A document
/// that fails the boot materializer's guards projects no typed view (the verbatim text is still
/// returned).
pub fn project_config(yaml: Option<&str>) -> ClientAgentConfig {
    project_config_with(yaml, &EffectiveCapabilities::default())
}

/// [`project_config`] over an explicit effective set, so declared children may
/// name extension capabilities.
pub fn project_config_with(
    yaml: Option<&str>,
    capabilities: &EffectiveCapabilities,
) -> ClientAgentConfig {
    let Some(yaml) = yaml else {
        return ClientAgentConfig {
            config_yaml: None,
            capabilities: Vec::new(),
            declared_children: Vec::new(),
            llm: None,
        };
    };
    let Ok(decls) = parse_agents_config_with(Some(yaml.as_bytes()), capabilities) else {
        return ClientAgentConfig {
            config_yaml: Some(yaml.to_string()),
            capabilities: Vec::new(),
            declared_children: Vec::new(),
            llm: None,
        };
    };
    let mut capabilities = Vec::new();
    if let Ok(doc) = parse_mapping(yaml.as_bytes()) {
        if let Some(caps) = doc
            .get(str_value("capabilities"))
            .and_then(Value::as_mapping)
        {
            for (key, value) in caps {
                let Some(name) = key.as_str() else { continue };
                let (enabled, auto_grant, params) = match value {
                    Value::Bool(b) => (*b, true, Vec::new()),
                    Value::Mapping(m) => {
                        let auto_grant =
                            !matches!(m.get(str_value("auto-grant")), Some(Value::Bool(false)));
                        let params = m
                            .iter()
                            .filter(|(k, _)| k.as_str() != Some("auto-grant"))
                            .filter_map(|(k, v)| {
                                let key = k.as_str()?.to_string();
                                let mut value = serde_yml::to_string(v).ok()?;
                                while value.ends_with('\n') {
                                    value.pop();
                                }
                                value.truncate(MAX_PROJECTED_PARAM_BYTES);
                                Some(ClientCapParam { key, value })
                            })
                            .take(MAX_PROJECTED_PARAMS)
                            .collect();
                        (true, auto_grant, params)
                    }
                    _ => (false, true, Vec::new()),
                };
                capabilities.push(ClientAgentCapability {
                    name: name.to_string(),
                    enabled,
                    auto_grant,
                    params,
                });
            }
        }
    }
    ClientAgentConfig {
        config_yaml: Some(yaml.to_string()),
        capabilities,
        declared_children: decls.iter().map(declared_child).collect(),
        llm: project_llm(yaml),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MODULE-010 D4 — an agent that never ran on this release still has its task files where
    /// an older one kept them; the delete's archiver moves them over first, so the parent gets
    /// them.
    #[test]
    fn the_delete_archives_the_task_files_an_older_release_left() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("root");
        let agent = tmp.path().join("kid");
        let legacy = agent.join(".agent/memory/tasks/t1");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::write(
            legacy.join("summary.yaml"),
            "brief: sort the seed packets\n",
        )
        .unwrap();
        AdoptingArchiver(FsMemoryArchiver::new())
            .archive_agent_tasks("kid", &agent, &parent)
            .unwrap();
        assert!(parent
            .join(".agent/tasks/archived-agents/kid/active/t1/summary.yaml")
            .is_file());
        assert!(!cap_lifecycle::task_history_left(&agent));
    }

    #[test]
    fn projects_capability_shapes() {
        let cfg = project_config(Some(
            "capabilities:\n  fs: true\n  llm: false\n  secrets:\n    auto-grant: false\n    scope: [a, b]\nagents:\n  - alias: r\n    template: explorer\n    target-path: teams/r\n",
        ));
        let by_name = |n: &str| {
            cfg.capabilities
                .iter()
                .find(|c| c.name == n)
                .unwrap()
                .clone()
        };
        assert!(by_name("fs").enabled && by_name("fs").auto_grant);
        assert!(!by_name("llm").enabled);
        let secrets = by_name("secrets");
        assert!(secrets.enabled && !secrets.auto_grant);
        assert_eq!(secrets.params.len(), 1);
        assert_eq!(secrets.params[0].key, "scope");
        assert_eq!(cfg.declared_children[0].alias, "r");
        assert_eq!(cfg.declared_children[0].target_path, "teams/r");
    }

    #[test]
    fn projects_llm_block() {
        let cfg = project_config(Some(
            "capabilities:\n  llm: true\nllm:\n  provider: local\n  model: tiny\n  constraint: device:mac\n",
        ));
        let llm = cfg.llm.expect("typed llm view");
        assert_eq!(llm.provider.as_deref(), Some("local"));
        assert_eq!(llm.model.as_deref(), Some("tiny"));
        assert_eq!(llm.constraint.as_deref(), Some("device:mac"));
        assert!(project_config(Some("capabilities:\n  fs: true\n"))
            .llm
            .is_none());
        // Malformed block: no typed view, verbatim text kept.
        let cfg = project_config(Some("capabilities:\n  fs: true\nllm:\n  providr: x\n"));
        assert!(cfg.llm.is_none());
        assert!(cfg.config_yaml.unwrap().contains("providr"));
        assert_eq!(cfg.capabilities.len(), 1, "the rest still projects");
    }

    #[test]
    fn malformed_hierarchy_projects_no_typed_view() {
        let cfg = project_config(Some("capabilities:\n  fs: true\nagents:\n  - bogus: 1\n"));
        assert!(cfg.capabilities.is_empty());
        assert!(cfg.declared_children.is_empty());
        assert!(cfg.config_yaml.is_some());
    }

    #[test]
    fn hierarchy_capabilities_must_be_covered() {
        assert!(check_hierarchy_capabilities(
            "capabilities:\n  fs: true\nagents:\n  - alias: a\n    template: t\n    target-path: a\n    capabilities: [fs]\n    children:\n      - alias: b\n        template: t\n        target-path: b\n        capabilities: [fs]\n"
        )
        .is_ok());
        // root lacks llm
        assert!(check_hierarchy_capabilities(
            "capabilities:\n  fs: true\nagents:\n  - alias: a\n    template: t\n    target-path: a\n    capabilities: [llm]\n"
        )
        .is_err());
        // grandchild exceeds its parent
        assert!(check_hierarchy_capabilities(
            "capabilities:\n  fs: true\n  llm: true\nagents:\n  - alias: a\n    template: t\n    target-path: a\n    capabilities: [fs]\n    children:\n      - alias: b\n        template: t\n        target-path: b\n        capabilities: [llm]\n"
        )
        .is_err());
        // opted-out (`fs: false`) does not cover a child
        assert!(check_hierarchy_capabilities(
            "capabilities:\n  fs: false\nagents:\n  - alias: a\n    template: t\n    target-path: a\n    capabilities: [fs]\n"
        )
        .is_err());
        // no hierarchy ⇒ trivially consistent
        assert!(check_hierarchy_capabilities("capabilities:\n  fs: true\n").is_ok());
    }

    #[test]
    fn nested_decl_edit_helpers() {
        let mut doc = parse_mapping(
            b"agents:\n  - alias: a\n    template: t\n    target-path: a\n    children:\n      - alias: b\n        template: t\n        target-path: b\n",
        )
        .unwrap();
        {
            let seq = decl_sequence_mut(&mut doc);
            assert!(find_decl_mut(seq, "b").is_some());
            assert!(find_decl_mut(seq, "zzz").is_none());
            let removed = remove_decl(seq, "b").expect("nested removal");
            assert_eq!(decl_alias(&removed), Some("b"));
            assert!(find_decl_mut(seq, "b").is_none());
            assert!(find_decl_mut(seq, "a").is_some());
        }
    }

    #[test]
    fn create_agent_skips_reserved_handle() {
        assert_eq!(derive_agent_id("User").as_deref(), Some("user"));
        assert_eq!(
            skip_reserved_user_handle("user", |_| false).as_deref(),
            Some("user-2")
        );
        assert_eq!(
            skip_reserved_user_handle("User", |_| false).as_deref(),
            Some("user-2")
        );
        assert_eq!(
            skip_reserved_user_handle("writer", |_| false).as_deref(),
            Some("writer")
        );
        assert_eq!(
            skip_reserved_user_handle("user", |h| h == "user-2").as_deref(),
            Some("user-3")
        );

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let tree = AgentTreeStore::new(tmp.path().to_path_buf()).expect("tree");
        let adapter = adapter_for_settle(tree.clone());
        let req = ClientCreateAgentRequest {
            agent_id: None,
            parent: None,
            workspace_path: None,
            template_ref: "default".into(),
            capabilities: Vec::new(),
            display_name: Some("User".into()),
            config_yaml: None,
            llm: None,
        };
        assert_eq!(adapter.settle_handle(&req).expect("empty tree"), "user-2");

        let root_dir = tmp.path().join("root");
        let taken_dir = root_dir.join("taken");
        std::fs::create_dir_all(&taken_dir).expect("dirs");
        let root_id = AgentId("root".into());
        tree.insert_root(AgentNode {
            id: root_id.clone(),
            kind: AgentKind::Root,
            parent: None,
            workspace_path: root_dir,
            capabilities: Vec::new(),
            template_ref: None,
            status: AgentStatus::Active,
        })
        .expect("root");
        tree.insert_child_with_handle(
            &root_id,
            AgentNode {
                id: AgentId("taken".into()),
                kind: AgentKind::Child,
                parent: Some(root_id.clone()),
                workspace_path: taken_dir,
                capabilities: Vec::new(),
                template_ref: None,
                status: AgentStatus::Active,
            },
            Some("user-2".into()),
        )
        .expect("user-2 taken");
        assert_eq!(adapter.settle_handle(&req).expect("collision"), "user-3");
    }

    fn adapter_for_settle(tree: AgentTreeStore) -> AgentAdminAdapter {
        use advance_runtime::config::{RuntimeConfig, RuntimeConfigProvider};
        use cap_lifecycle::templates::BuiltinTemplateRegistry;

        struct NoopSpawn;
        impl Spawner for NoopSpawn {
            fn spawn_child(&self, _: SpawnChildConfig) -> Result<AgentId, SpawnError> {
                Err(SpawnError::InvalidConfig("test".into()))
            }
            fn spawn_sub(
                &self,
                _: cap_lifecycle::spawn::SpawnSubConfig,
            ) -> Result<AgentId, SpawnError> {
                Err(SpawnError::InvalidConfig("test".into()))
            }
        }
        struct NoopTerm;
        impl TerminateController for NoopTerm {
            fn terminate_child(&self, _: &str, _: &str) -> Result<(), LifecycleError> {
                Ok(())
            }
            fn terminate_agent(&self, _: &str, _: &str) -> Result<(), LifecycleError> {
                Ok(())
            }
            fn handle_crash(&self, _: &str, _: &str) -> Result<(), LifecycleError> {
                Ok(())
            }
        }
        struct Cfg(std::sync::Arc<RuntimeConfig>);
        impl RuntimeConfigProvider for Cfg {
            fn current(&self) -> std::sync::Arc<RuntimeConfig> {
                std::sync::Arc::clone(&self.0)
            }
            fn subscribe(&self) -> tokio::sync::mpsc::Receiver<std::sync::Arc<RuntimeConfig>> {
                tokio::sync::mpsc::channel(1).1
            }
            fn last_error(&self) -> Option<String> {
                None
            }
        }
        const BOOT: &str = r#"
wasm:
  max_memory_pages: 1024
  epoch_interruption_ms: 100
  fuel_enabled: false
llm-providers: []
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
"#;
        let cfg: RuntimeConfig = serde_yml::from_str(BOOT).expect("runtime config");
        AgentAdminAdapter::new(
            tree,
            Arc::new(NoopSpawn),
            Arc::new(NoopTerm),
            Arc::new(BuiltinTemplateRegistry::default()),
            AgentId("root".into()),
            Arc::new(Cfg(std::sync::Arc::new(cfg))),
        )
    }

    /// The cascade's flush empties the key the agent resolves to only when the flush check
    /// finds it the agent's own or no one's — asked with the agent's bare id and that key —
    /// and without a check, always.
    #[test]
    fn a_flush_empties_only_what_the_check_finds_the_agents_own() {
        let store = Arc::new(MailboxStore::new(
            std::num::NonZeroUsize::new(8).expect("capacity"),
        ));
        let resolver: MailboxKeyResolver = Arc::new(|bare: &str| format!("agent:{bare}"));
        let waiting = || store.get("agent:kid").map(|mailbox| mailbox.depth());
        let deliver = || {
            store
                .get_or_create("agent:kid")
                .expect("mailbox")
                .deliver(Message {
                    id: "for-kid".to_string(),
                    kind: MessageKind::User,
                    from: "user:test".to_string(),
                    to: "agent:kid".to_string(),
                    payload: b"hello".to_vec(),
                    context: None,
                    timestamp: std::time::SystemTime::now(),
                    origin: None,
                })
                .expect("delivered");
        };
        deliver();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let elsewhere = {
            let asked = asked.clone();
            ColonMailboxCascade::new(store.clone(), resolver.clone()).with_flush_check(Arc::new(
                move |bare: &str, key: &str| {
                    asked
                        .lock()
                        .unwrap()
                        .push((bare.to_string(), key.to_string()));
                    false
                },
            ))
        };
        elsewhere.flush_mailbox("kid").expect("flushed");
        assert_eq!(waiting(), Some(1), "another agent's: kept");
        assert_eq!(
            *asked.lock().unwrap(),
            [("kid".to_string(), "agent:kid".to_string())]
        );

        ColonMailboxCascade::new(store.clone(), resolver.clone())
            .with_flush_check(Arc::new(|_: &str, _: &str| true))
            .flush_mailbox("kid")
            .expect("flushed");
        assert_eq!(waiting(), Some(0), "its own: emptied");

        deliver();
        ColonMailboxCascade::new(store.clone(), resolver)
            .flush_mailbox("kid")
            .expect("flushed");
        assert_eq!(waiting(), Some(0), "no check: emptied");
    }
}
