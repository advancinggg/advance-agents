//! CONTRACT-190 provider ports (m020-s2).
//!
//! The run/message/tool families consume the host-side MODULE-008/006/017 surfaces through these
//! **client-api-owned SYNC provider ports**. The ports are expressed only in client-api DTOs +
//! primitives + [`ProviderError`] — the client-api lib takes NO dependency on the provider crates.
//! Concrete adapters that bind the REAL `RunManager` / `MailboxDispatcher` / `CallableInventory`
//! (bridging their async methods with an adapter-owned `tokio` runtime + `block_on`) live in the CLI
//! composition root (Wave-25); m020-s2 witnesses them with real-provider test adapters.
//!
//! **Fail-closed**: each family's provider is an [interior-mutable slot](RunProviderSlot). A handler
//! reads the slot; an empty slot yields `module_unavailable`. Routes are ALWAYS registered, so an
//! absent provider yields `module_unavailable` (not `unknown_route`). Absence MUST be structural (the
//! slot is `None`) — an `EmptyCallableInventory` and a genuinely-wired-but-empty inventory are
//! indistinguishable at the reader surface, so the port never adapts the Empty placeholder.

use std::sync::{Arc, RwLock};

use advance_shared_types::security_validator::LeakDetector;
use advance_shared_types::sensitive_observation::SensitiveObservationRedactor;

use crate::agents::{
    ClientAgentControlRequest, ClientAgentControlResult, ClientAgentDeleteResult,
    ClientAgentDetail, ClientAgentSummary, ClientAgentTemplate, ClientAgentsMd,
    ClientCreateAgentRequest, ClientDeleteAgentRequest, ClientSetAgentsMdRequest,
    ClientStopAgentRequest, ClientUpdateAgentRequest,
};
use crate::conversation::{
    ClientConversationPage, ClientConversationQueryRequest, ClientConversationTopic,
    ClientConversationTopicList, ClientConversationTurnDetail, ClientConversationTurnDetailRequest,
    ClientRenameTopicRequest,
};
use crate::costs::{
    ClientAgentCostEntry, ClientAgentCostReport, ClientProviderCostEntry, ClientProviderCostReport,
    ValidatedCostWindow,
};
use crate::cursor::ClientCursorCodec;
use crate::entities::{
    ClientEntityApplyRequest, ClientEntityCreateRequest, ClientEntityPage,
    ClientEntityPatchRequest, ClientEntityQueryRequest, ClientEntityRow, ClientEntityTarget,
    ClientSchema,
};
use crate::envelope::{ClientError, ClientErrorCode};
use crate::events::ClientEventProvider;
use crate::executions::{
    ClientCreateExecutionRequest, ClientExecutionDeleteResult, ClientExecutionDetail,
    ClientExecutionList, ClientExecutionQueryRequest, ClientUpdateExecutionRequest,
};
use crate::files::{
    ClientFileMutationResult, ClientFileSearchResult, ClientFileStat, ClientFileVersionResult,
    ClientFileWriteResult, FileReadSource, FileReadVersion, FileUploadHandle, FileUploadSink,
    FileWriteTarget, FilesActor, FilesCommitBatch, FilesCopyItem, FilesDelete, FilesExternalItem,
    FilesFailure, FilesListPage, FilesListQuery, FilesMkdir, FilesMoveItem, FilesPath,
    FilesReadQuery, FilesRestore, FilesSaveVersion, FilesSearchQuery, FilesStatQuery, WriteCheck,
};
use crate::git::{
    ClientGitCheckpointEntry, ClientGitCheckpointList, ClientGitCommitDetail, ClientGitCommitPage,
    ClientGitCreateCheckpointRequest, ClientGitFileAt, ClientGitFileHistory,
    ClientGitRollbackResult, ClientGitStatus, ValidatedGitCommitQuery,
};
use crate::messages::{ClientMessageAck, ClientMessageStatus, ClientSendMessageRequest};
use crate::packs::{
    ClientPackApplyResult, ClientPackDetail, ClientPackInstallRequest, ClientPackInstallResult,
    ClientPackSummary, ClientPackUninstallResult,
};
use crate::provider_admin::{
    ClientCreateProviderRequest, ClientProviderDeleteResult, ClientProviderKeyResult,
    ClientProviderPreflightResult, ClientProviderSignIn, ClientProviderSignInStart,
    ClientProviderSignOut, ClientProviderSummary, ClientProviderUsage, ClientUpdateProviderRequest,
    ProviderAdminOutcome,
};
use crate::providers::grants::{BoundGrantApprovalPort, PendingGrantListPort};
use crate::providers::history::{BoundHistoryReadPort, UnboundHistoryReadPort};
use crate::runs::{ClientAgentTreeNode, ClientRunMutation, ClientRunSummary};
use crate::secrets_admin::{ClientSecretsMode, ClientSetSecretsModeRequest};
use crate::session::Principal;
use crate::tools::ClientToolInventory;

/// The `ClientError.details` token carried by an `invalid_request` whose cause is an agent
/// `llm.provider` that names no configured `llm-providers[].id` (lane agent-llm-policy).
pub const UNKNOWN_PROVIDER_DETAIL: &str = "unknown_provider";

/// The `ClientError.details` token carried by an `invalid_state` whose cause is an operation
/// that does not apply to the provider entry's credential source: a sign-in route on an
/// API-key entry, or a key route on a `chatgpt-oauth` entry.
pub const AUTH_SOURCE_MISMATCH_DETAIL: &str = "auth_source_mismatch";

/// The `ClientError.details` token of an `invalid_state` whose cause is an operator
/// restore plan over the compose cap (10 000 paths / 256 MiB). Inner string is the
/// same token; adapters construct [`ProviderError::InvalidState`] with it.
pub const TOO_MANY_ENTRIES_DETAIL: &str = "too_many_entries";

/// The `ClientError.details` token of an `invalid_request` whose cause is a provider entry's
/// `generate_timeout_secs` outside its range: 5–900 seconds, at most 300 on a `chatgpt-oauth`
/// entry.
pub const INVALID_GENERATE_TIMEOUT_DETAIL: &str = "invalid_generate_timeout";

/// The `ClientError.details` token of an `invalid_request` whose cause is a
/// `generate_timeout_secs` on an entry that cannot apply it (only `cloud-http` and `local`
/// entries can).
pub const GENERATE_TIMEOUT_UNSUPPORTED_DETAIL: &str = "generate_timeout_unsupported";

/// The `ClientError.details` token of an `invalid_request` whose cause is a `reasoning_effort`
/// that is not one of `none | minimal | low | medium | high | xhigh`.
pub const INVALID_REASONING_EFFORT_DETAIL: &str = "invalid_reasoning_effort";

/// The `ClientError.details` token of an `invalid_request` whose cause is a `reasoning_effort`
/// on an entry that cannot send it (another backend class, the `anthropic-messages` dialect, or
/// a `chatgpt-oauth` entry).
pub const REASONING_EFFORT_UNSUPPORTED_DETAIL: &str = "reasoning_effort_unsupported";

/// The `ClientError.details` token of an `invalid_request` whose cause is a `system_messages`
/// that is not one of `separate | merge`.
pub const INVALID_SYSTEM_MESSAGES_DETAIL: &str = "invalid_system_messages";

/// The `ClientError.details` token of an `invalid_request` whose cause is a `system_messages`
/// on an entry that cannot apply it (another backend class, a dialect other than
/// `openai-chat`, or a `chatgpt-oauth` entry).
pub const SYSTEM_MESSAGES_UNSUPPORTED_DETAIL: &str = "system_messages_unsupported";

/// The provider-entry setting tokens an adapter may carry as the inner string of
/// [`ProviderError::InvalidRequest`]: each is projected as an `invalid_request` with that token
/// as its only detail.
pub const PROVIDER_SETTING_DETAILS: &[&str] = &[
    INVALID_GENERATE_TIMEOUT_DETAIL,
    GENERATE_TIMEOUT_UNSUPPORTED_DETAIL,
    INVALID_REASONING_EFFORT_DETAIL,
    REASONING_EFFORT_UNSUPPORTED_DETAIL,
    INVALID_SYSTEM_MESSAGES_DETAIL,
    SYSTEM_MESSAGES_UNSUPPORTED_DETAIL,
];

/// The `ClientError.details` token of a `module_unavailable` whose cause is a child process the
/// host's `ProcessPolicy::Forbid` refused (ADR 2026-10-03 D3).
pub const PROCESS_FORBIDDEN_DETAIL: &str = advance_shared_types::process_policy::PROCESS_FORBIDDEN;

/// A client-safe provider error. Adapters map raw `RunError`/`MsgError`/`SkillError` to a
/// `ProviderError` VARIANT (operation-scoped; the only inner-string match is
/// `MsgError::InvalidTarget("reply_not_authorized")`), and the handler maps `ProviderError` to a
/// stable [`ClientErrorCode`]. A raw provider error struct never reaches the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// A run/message/agent named by the request does not exist. → `not_found`
    NotFound(String),
    /// A reply is attempted by a principal other than the inbound recipient. → `reply_not_authorized`
    NotAuthorized(String),
    /// The operation is not valid for the resource's current state. → `invalid_state`
    InvalidState(String),
    /// The caller is not permitted (host-side authorization). → `forbidden`
    Forbidden(String),
    /// The request payload exceeds a provider-side bound. → `request_too_large`
    TooLarge(String),
    /// The provider is absent/unhealthy (or a bridged call failed). → `module_unavailable`
    Unavailable(String),
    /// The resource a create names already exists (agent id / workspace territory taken).
    /// → `already_exists`
    AlreadyExists(String),
    /// The request is well-formed at the envelope level but semantically invalid for the
    /// provider (unknown template, unparseable config document, a root agent named by a delete,
    /// a Sub named as a parent, …). → `invalid_request`. An inner string that is one of
    /// [`PROVIDER_SETTING_DETAILS`] is that response's only detail; any other stays log-only.
    InvalidRequest(String),
    /// Lane agent-llm-policy: an agent's `llm.provider` names an `llm-providers[].id` that is
    /// not in the live runtime config. → `invalid_request` with details `["unknown_provider"]`
    /// (the ONE stable detail token clients may switch on; the inner id is log-only).
    UnknownProvider(String),
    /// The request asks for something this build/platform cannot serve (a `keychain-sync`
    /// secrets mode on a non-Apple host). → `invalid_request` with details
    /// `["platform_unsupported"]` so a client can distinguish it from a malformed request.
    PlatformUnsupported(String),
    /// The operation does not apply to the provider entry's credential source (a sign-in route
    /// on an API-key entry, a key route on a `chatgpt-oauth` entry). → `invalid_state` with
    /// details `["auth_source_mismatch"]` so a client can tell it from a state that will change
    /// by itself (the inner string is log-only).
    AuthSourceMismatch(String),
    /// The operation needs a child process the host forbids (an `agent-cli` probe or create, a
    /// `git` pack source). → `module_unavailable` with details `["process_forbidden"]`; the inner
    /// string is log-only.
    ProcessForbidden(String),
    /// A typed files-family failure (CONTRACT-246 detail registry).
    Files(FilesFailure),
}

impl ProviderError {
    /// Project to the stable client-facing [`ClientError`] with a FIXED, client-safe message per
    /// code. The `ProviderError` inner string (a PII-free internal identifier, retained for
    /// logging/`Debug`) is intentionally NOT forwarded to the client-visible message — so projection
    /// safety is STRUCTURALLY enforced: no adapter (including the Wave-25 production adapter) can
    /// leak a raw provider reason string into `ClientError.message` even by mistake. Clients switch
    /// on the stable code, not the message (§2.12).
    pub fn into_client_error(self) -> ClientError {
        if let ProviderError::Files(failure) = self {
            return failure.into_client_error();
        }
        if let ProviderError::PlatformUnsupported(_) = self {
            return ClientError::new(ClientErrorCode::InvalidRequest, "invalid request")
                .with_details(vec!["platform_unsupported".to_string()]);
        }
        let (code, message): (ClientErrorCode, &'static str) = match self {
            ProviderError::NotFound(_) => (ClientErrorCode::NotFound, "resource not found"),
            ProviderError::NotAuthorized(_) => {
                (ClientErrorCode::ReplyNotAuthorized, "reply not authorized")
            }
            ProviderError::InvalidState(msg) if msg == TOO_MANY_ENTRIES_DETAIL => {
                return ClientError::new(
                    ClientErrorCode::InvalidState,
                    "operation not valid for the resource's current state",
                )
                .with_details(vec![TOO_MANY_ENTRIES_DETAIL.to_string()]);
            }
            ProviderError::InvalidState(_) => (
                ClientErrorCode::InvalidState,
                "operation not valid for the resource's current state",
            ),
            ProviderError::Forbidden(_) => (ClientErrorCode::Forbidden, "insufficient scope"),
            ProviderError::TooLarge(_) => (ClientErrorCode::RequestTooLarge, "request too large"),
            ProviderError::Unavailable(_) => {
                (ClientErrorCode::ModuleUnavailable, "provider unavailable")
            }
            ProviderError::AlreadyExists(_) => {
                (ClientErrorCode::AlreadyExists, "resource already exists")
            }
            ProviderError::InvalidRequest(detail)
                if PROVIDER_SETTING_DETAILS.contains(&detail.as_str()) =>
            {
                return ClientError::new(ClientErrorCode::InvalidRequest, "invalid request")
                    .with_details(vec![detail]);
            }
            ProviderError::InvalidRequest(_) | ProviderError::PlatformUnsupported(_) => {
                (ClientErrorCode::InvalidRequest, "invalid request")
            }
            ProviderError::UnknownProvider(_) => {
                return ClientError::new(ClientErrorCode::InvalidRequest, "invalid request")
                    .with_details(vec![UNKNOWN_PROVIDER_DETAIL.to_string()]);
            }
            ProviderError::Files(_) => unreachable!("Files is returned above"),
            ProviderError::AuthSourceMismatch(_) => {
                return ClientError::new(
                    ClientErrorCode::InvalidState,
                    "operation not valid for the resource's current state",
                )
                .with_details(vec![AUTH_SOURCE_MISMATCH_DETAIL.to_string()]);
            }
            ProviderError::ProcessForbidden(_) => {
                return ClientError::new(
                    ClientErrorCode::ModuleUnavailable,
                    "provider unavailable",
                )
                .with_details(vec![PROCESS_FORBIDDEN_DETAIL.into()]);
            }
        };
        ClientError::new(code, message)
    }
}

/// Run-control provider (MODULE-008, CONTRACT-070/071). Run CREATION is NOT here — runs are created
/// via messaging/submit and appear in [`list_runs`](RunControlProvider::list_runs).
pub trait RunControlProvider: Send + Sync {
    fn list_runs(&self) -> Result<Vec<ClientRunSummary>, ProviderError>;
    fn agent_tree(&self) -> Result<Vec<ClientAgentTreeNode>, ProviderError>;
    fn pause(&self, run_id: &str, reason: Option<&str>)
        -> Result<ClientRunMutation, ProviderError>;
    fn resume(
        &self,
        run_id: &str,
        reason: Option<&str>,
    ) -> Result<ClientRunMutation, ProviderError>;
    fn cancel(
        &self,
        run_id: &str,
        reason: Option<&str>,
    ) -> Result<ClientRunMutation, ProviderError>;
}

/// Messaging provider (MODULE-006, CONTRACT-050). The client-adapter sender identity (an agent-style
/// id present in the tree) is owned by the adapter, not the client-api layer.
pub trait MessagingProvider: Send + Sync {
    fn send(&self, to: &str, payload: &[u8]) -> Result<ClientMessageAck, ProviderError>;
    fn send_message(
        &self,
        request: &ClientSendMessageRequest,
    ) -> Result<ClientMessageAck, ProviderError> {
        self.send(&request.to, request.payload.as_bytes())
    }
    fn message_status(&self, message_id: &str) -> Result<ClientMessageStatus, ProviderError>;
}

/// Tool/skill/MCP inventory provider (MODULE-017, CONTRACT-165). The returned inventory is already
/// grant-filtered + client-safe projected.
pub trait ToolsProvider: Send + Sync {
    fn inventory(&self, agent_id: &str) -> Result<ClientToolInventory, ProviderError>;
}

/// Agent administration provider (MODULE-005 tree + workspace territories, CONTRACT-040/041 host
/// side) behind the `agents` family. The adapter owns the real `AgentTreeStore`, spawner, terminate
/// controller, and the `.agent/config.yaml` / `.agent/AGENTS.md` / display-name files; every
/// argument it receives has already passed the handler-side validation in [`crate::agents`]. Read
/// results are client-safe projections (workspace paths are workspace-root-relative, never absolute
/// host paths).
pub trait AgentAdminProvider: Send + Sync {
    fn list_agents(&self) -> Result<Vec<ClientAgentSummary>, ProviderError>;
    fn get_agent(&self, agent_id: &str) -> Result<ClientAgentDetail, ProviderError>;
    /// Materialize a child agent under `request.parent` (root by default), record it in the
    /// declared hierarchy so it survives a daemon restart, and return its detail document.
    fn create_agent(
        &self,
        request: &ClientCreateAgentRequest,
    ) -> Result<ClientAgentDetail, ProviderError>;
    /// Replace the display name and/or the config document (validated before the write).
    fn update_agent(
        &self,
        agent_id: &str,
        request: &ClientUpdateAgentRequest,
    ) -> Result<ClientAgentDetail, ProviderError>;
    /// Terminate the agent and every descendant (the MODULE-005 cascade), remove it from the
    /// declared hierarchy, and remove its `.agent/` marker (plus the workspace when requested).
    fn delete_agent(
        &self,
        agent_id: &str,
        request: &ClientDeleteAgentRequest,
    ) -> Result<ClientAgentDeleteResult, ProviderError>;
    fn list_templates(&self) -> Result<Vec<ClientAgentTemplate>, ProviderError>;
    /// The agent's `.agent/AGENTS.md`. `content: null` when the file is absent. A symlink or
    /// other non-regular file is refused (never followed).
    fn get_agents_md(&self, agent_id: &str) -> Result<ClientAgentsMd, ProviderError>;
    /// Replace `.agent/AGENTS.md` in full. The handler has already bounded the document.
    fn set_agents_md(
        &self,
        agent_id: &str,
        request: &ClientSetAgentsMdRequest,
    ) -> Result<ClientAgentsMd, ProviderError>;
    /// A capability id outside the `[A-Za-z0-9_-]` charset that this provider admits in
    /// `capabilities` lists (the composition's extension capabilities). Default: none, so
    /// validation is exactly the charset rule.
    fn admits_capability_name(&self, name: &str) -> bool {
        let _ = name;
        false
    }
    /// Abort the agent's active turn (`CONTRACT-259`), optionally draining queued mailbox messages.
    fn stop_agent(
        &self,
        agent_id: &str,
        request: &ClientStopAgentRequest,
    ) -> Result<ClientAgentControlResult, ProviderError> {
        let _ = (agent_id, request);
        Err(ProviderError::Unavailable("agent-control".into()))
    }
    /// Pause mailbox dequeue for `agent_id` and abort any active turn (`CONTRACT-259`).
    fn pause_agent(
        &self,
        agent_id: &str,
        request: &ClientAgentControlRequest,
    ) -> Result<ClientAgentControlResult, ProviderError> {
        let _ = (agent_id, request);
        Err(ProviderError::Unavailable("agent-control".into()))
    }
    /// Resume mailbox dequeue for `agent_id` (`CONTRACT-259`).
    fn resume_agent(
        &self,
        agent_id: &str,
        request: &ClientAgentControlRequest,
    ) -> Result<ClientAgentControlResult, ProviderError> {
        let _ = (agent_id, request);
        Err(ProviderError::Unavailable("agent-control".into()))
    }
}

/// LLM spend attribution provider (MODULE-019 durable cost ledger, lane cost-attribution) behind
/// the `costs` family. The adapter binds the runtime's `CostLedgerQuery` (persisted
/// `llm.response` rows, survives restart) and projects to client DTOs. Every id/window it receives
/// has already passed handler-side validation in [`crate::costs`]. Unknown ids answer the zero
/// aggregate (the ledger does not know the agent tree); a failed store read is `Unavailable`.
pub trait CostProvider: Send + Sync {
    /// Per-agent totals, `cost_usd` descending then agent id.
    fn agent_totals(
        &self,
        window: &ValidatedCostWindow,
    ) -> Result<Vec<ClientAgentCostEntry>, ProviderError>;
    /// One agent's total + split by provider id.
    fn agent_report(
        &self,
        agent_id: &str,
        window: &ValidatedCostWindow,
    ) -> Result<ClientAgentCostReport, ProviderError>;
    /// Per-provider totals, `cost_usd` descending then provider id.
    fn provider_totals(
        &self,
        window: &ValidatedCostWindow,
    ) -> Result<Vec<ClientProviderCostEntry>, ProviderError>;
    /// One provider's total + split by agent id.
    fn provider_report(
        &self,
        provider_id: &str,
        window: &ValidatedCostWindow,
    ) -> Result<ClientProviderCostReport, ProviderError>;
}

/// Pack administration provider (MODULE-018 pack system) behind the `packs` family. The cli
/// adapter binds the ONE production `PackRegistry` (rescanned at boot and after every install /
/// uninstall) plus an `Installer` built from `RuntimeConfig.pack` (trust roots, registry url,
/// fetch timeout, capability catalog). Every id / request it receives has already passed
/// handler-side validation in [`crate::packs`].
///
/// Error projection: a pack that is already installed → `AlreadyExists`; an unknown
/// `{name}@{version}` → `NotFound`; an uninstall blocked by dependents → `InvalidState`; a
/// manifest whose `required-capabilities` exceed the request's `accepted_capabilities` →
/// `Forbidden`; a malformed / unsigned-but-claiming / checksum-failing pack → `InvalidRequest`;
/// a fetch / IO failure → `Unavailable`.
pub trait PackAdminProvider: Send + Sync {
    /// Installed packs, ordered by name then version.
    fn list_packs(&self) -> Result<Vec<ClientPackSummary>, ProviderError>;
    /// One installed pack with its declared provides.
    fn get_pack(&self, name: &str, version: &str) -> Result<ClientPackDetail, ProviderError>;
    /// Run the full install flow (source → fetch → checksum → approval → deps → copy → index →
    /// rescan) with the request's accepted capabilities as the approval decision.
    fn install_pack(
        &self,
        request: &ClientPackInstallRequest,
    ) -> Result<ClientPackInstallResult, ProviderError>;
    /// Remove an installed pack (refused while another installed pack depends on it).
    fn uninstall_pack(
        &self,
        name: &str,
        version: &str,
    ) -> Result<ClientPackUninstallResult, ProviderError>;
    /// Run one of an installed pack's workflows (spawn agents, submit components, register
    /// MCP servers) as the operator; a failed step is compensated by the applier.
    fn apply_pack_workflow(
        &self,
        name: &str,
        version: &str,
        workflow: &str,
    ) -> Result<ClientPackApplyResult, ProviderError>;
}

/// Entity data provider (entity-data lane E3) behind the `schema` + `entities` families. The
/// cli adapter wraps the ONE production `DataStore` the `data` host tool uses, so a client
/// write runs the same host-owned transaction an agent write runs (validation, transitions,
/// derived fields, canonical write, commit, index, `data.entity_changed`). Every id / request
/// it receives has already passed handler-side validation in [`crate::entities`].
///
/// Error projection: unknown entity → `NotFound`; an undeclared transition, a failed
/// operation precondition, or a container at its item cap → `InvalidState`; a malformed
/// record / op / target the host refuses → `InvalidRequest`; a territory the agent may not
/// touch → `Forbidden`; an operation whose tool is not installed, or a store IO failure →
/// `Unavailable`.
pub trait EntityProvider: Send + Sync {
    /// The merged meta-schema (aspects, fields, queries, views, operations + availability).
    fn describe(&self) -> Result<ClientSchema, ProviderError>;
    /// A named or ad-hoc query over one agent's entities (bounded page, newest first by
    /// default).
    fn query(&self, request: &ClientEntityQueryRequest) -> Result<ClientEntityPage, ProviderError>;
    /// One row by entity id.
    fn get(&self, agent_id: &str, entity_id: &str) -> Result<ClientEntityRow, ProviderError>;
    /// A new inline item under the file at `request.parent`.
    fn create(&self, request: &ClientEntityCreateRequest)
        -> Result<ClientEntityRow, ProviderError>;
    /// Set / unset fields of one record.
    fn patch(
        &self,
        entity_id: &str,
        request: &ClientEntityPatchRequest,
    ) -> Result<ClientEntityRow, ProviderError>;
    /// Run a schema-declared logic operation; returns every row it touched.
    fn apply(
        &self,
        entity_id: &str,
        request: &ClientEntityApplyRequest,
    ) -> Result<Vec<ClientEntityRow>, ProviderError>;
    /// Item → its own file; file → a directory with `index.md`.
    fn promote(&self, agent_id: &str, entity_id: &str)
        -> Result<ClientEntityTarget, ProviderError>;
    /// The inverse of `promote`.
    fn demote(&self, agent_id: &str, entity_id: &str) -> Result<ClientEntityTarget, ProviderError>;
}

/// LLM provider administration provider (MODULE-001 `llm-providers` config + MODULE-012 key
/// custody) behind the `providers` family (lane providers-family). The cli adapter owns the
/// workspace's `runtime-config.yaml` writer (advance-home), the daemon's LIVE `SecretStore`
/// (the same instance the LLM egress chain resolves keys from — a second `FileSecretStorage`
/// would not see the write), the config watcher it waits on for the applied reload, and the
/// first-open preflight port. Every id / request it receives has already passed handler-side
/// validation in [`crate::provider_admin`]. Summaries never carry key material.
///
/// Error projection: unknown id → `NotFound`; duplicate id, or a `chatgpt-oauth` create naming
/// a secret that already holds a value → `AlreadyExists`; the runtime's
/// `load_config` rejecting the rewritten document → `InvalidRequest`; deleting the last entry
/// or an entry an agent's `llm.provider` pins → `InvalidState`; a config / secret-store read or
/// write failure → `Unavailable`; a sign-in route on an entry that does not sign in, or a key
/// route on an entry that does → `AuthSourceMismatch`. A FAILED preflight is not an error:
/// `set_key` answers `stored: false` with the verdict and leaves the old key untouched. The
/// outcome of a sign-in is not an error either: it is read as the `state` / `reason` of
/// [`ClientProviderSignIn`].
pub trait ProviderAdminProvider: Send + Sync {
    /// Every entry in YAML order (index 0 is `selected`).
    fn list_providers(&self) -> Result<Vec<ClientProviderSummary>, ProviderError>;
    fn get_provider(&self, provider_id: &str) -> Result<ClientProviderSummary, ProviderError>;
    /// Append a new entry (never selected unless it is the only one) — no key material.
    fn create_provider(
        &self,
        request: &ClientCreateProviderRequest,
    ) -> Result<ProviderAdminOutcome<ClientProviderSummary>, ProviderError>;
    /// Replace the request's fields on an existing entry; untouched keys survive verbatim.
    fn update_provider(
        &self,
        provider_id: &str,
        request: &ClientUpdateProviderRequest,
    ) -> Result<ProviderAdminOutcome<ClientProviderSummary>, ProviderError>;
    /// Remove an entry (refused for the last one / a referenced one). Stored keys are kept.
    fn delete_provider(
        &self,
        provider_id: &str,
    ) -> Result<ProviderAdminOutcome<ClientProviderDeleteResult>, ProviderError>;
    /// Preflight (cloud-http) then store the key under the entry's `api-key-secret` name.
    fn set_key(
        &self,
        provider_id: &str,
        key: &str,
    ) -> Result<ProviderAdminOutcome<ClientProviderKeyResult>, ProviderError>;
    /// Drop the stored key (no-op when absent).
    fn clear_key(&self, provider_id: &str) -> Result<ClientProviderSummary, ProviderError>;
    /// Re-check the stored key against the provider's generate path.
    fn preflight(&self, provider_id: &str) -> Result<ClientProviderPreflightResult, ProviderError>;
    /// `agent-cli`: the vendor CLI's own subscription allowance (no key, no turn). Other
    /// classes answer `ok: false` / `unsupported-backend-class`. The default answers
    /// `Unavailable` for adapters that predate the read.
    fn usage(&self, provider_id: &str) -> Result<ClientProviderUsage, ProviderError> {
        let _ = provider_id;
        Err(ProviderError::Unavailable("usage".into()))
    }
    /// Move the entry to index 0 (the runtime's default provider).
    fn select_provider(
        &self,
        provider_id: &str,
    ) -> Result<ProviderAdminOutcome<ClientProviderSummary>, ProviderError>;
    /// `chatgpt-oauth`: begin a browser sign-in and return the URL the user opens plus the
    /// attempt's deadline. Returns promptly; the attempt completes in the background and is
    /// read through [`sign_in_status`](ProviderAdminProvider::sign_in_status). A new start
    /// replaces a pending attempt. A secret holding another installation's sign-in is refused
    /// with `Unavailable` (its state reads `signed-out` / `unavailable`). The default answers
    /// `Unavailable` for adapters without a sign-in.
    fn sign_in_start(&self, provider_id: &str) -> Result<ClientProviderSignInStart, ProviderError> {
        let _ = provider_id;
        Err(ProviderError::Unavailable("sign-in".into()))
    }
    /// `chatgpt-oauth`: the entry's sign-in state. Never a token.
    fn sign_in_status(&self, provider_id: &str) -> Result<ClientProviderSignIn, ProviderError> {
        let _ = provider_id;
        Err(ProviderError::Unavailable("sign-in".into()))
    }
    /// `chatgpt-oauth`: abandon a pending attempt (a no-op without one) and return the state
    /// that results.
    fn sign_in_cancel(&self, provider_id: &str) -> Result<ClientProviderSignIn, ProviderError> {
        let _ = provider_id;
        Err(ProviderError::Unavailable("sign-in".into()))
    }
    /// `chatgpt-oauth`: revoke and drop the stored session. The entry itself is kept.
    fn sign_out(&self, provider_id: &str) -> Result<ClientProviderSignOut, ProviderError> {
        let _ = provider_id;
        Err(ProviderError::Unavailable("sign-in".into()))
    }
}

/// Secrets-mode administration provider behind the
/// `secrets` family. The cli adapter reads the home's `secrets:` block through the validating
/// config loader and rewrites ONLY that block (tmp + `load_config` + rename); a mode change
/// applies at the next daemon start (the handler attaches `restart_required`). Every request
/// it receives has already passed handler-side validation in [`crate::secrets_admin`].
///
/// Error projection: `keychain-sync` requested on a platform without the synchronizable
/// data-protection keychain → `PlatformUnsupported`; a rewritten config the loader rejects →
/// `InvalidRequest`; an unreadable config / failed write → `Unavailable`.
/// Workspace Git history (git-family PR-2..4) behind the `git` family. The
/// production adapter wraps [`advance_git::GitHistoryReader`] (and the named-
/// checkpoint / rollback surfaces for writes). Every id / path / cursor it
/// receives has already passed handler-side validation in [`crate::git`].
///
/// Honesty: a missing / off-`main` / unreadable repository is a **status** on
/// the DTO (`repo: "missing"` / `"not_main"` / `"unreadable"`), never
/// `Unavailable`. `Unavailable` is reserved for an absent slot (the handler
/// maps that to `module_unavailable` before this trait is called) or a
/// write that cannot open the repository.
pub trait GitHistoryProvider: Send + Sync {
    fn status(&self) -> Result<ClientGitStatus, ProviderError>;
    fn commits(
        &self,
        query: &ValidatedGitCommitQuery,
    ) -> Result<ClientGitCommitPage, ProviderError>;
    fn commit_detail(&self, sha: &str) -> Result<ClientGitCommitDetail, ProviderError>;
    fn checkpoints(&self, agent_id: Option<&str>)
        -> Result<ClientGitCheckpointList, ProviderError>;
    fn file_history(&self, path: &str) -> Result<ClientGitFileHistory, ProviderError>;
    fn file_at(&self, path: &str, sha: &str) -> Result<ClientGitFileAt, ProviderError>;
    fn create_checkpoint(
        &self,
        request: &ClientGitCreateCheckpointRequest,
    ) -> Result<ClientGitCheckpointEntry, ProviderError>;
    fn rollback_to_checkpoint(
        &self,
        agent_id: &str,
        label: &str,
        principal: &Principal,
    ) -> Result<ClientGitRollbackResult, ProviderError>;
}

/// Vault working-tree provider (CONTRACT-246) behind the `files` family. The production
/// adapter is OSS-6 (`WiredFilesProvider`); a method body may answer `Unavailable` until then.
pub trait FilesProvider: Send + Sync {
    fn list(&self, q: &FilesListQuery) -> Result<FilesListPage, ProviderError>;
    fn stat(&self, q: &FilesStatQuery) -> Result<ClientFileStat, ProviderError>;
    fn search(&self, q: &FilesSearchQuery) -> Result<ClientFileSearchResult, ProviderError>;
    fn prepare_read(&self, q: &FilesReadQuery) -> Result<FileReadVersion, ProviderError>;
    fn open_read(
        &self,
        path: &FilesPath,
        v: &FileReadVersion,
    ) -> Result<FileReadSource, ProviderError>;
    fn check_write(
        &self,
        actor: &FilesActor,
        t: &FileWriteTarget,
    ) -> Result<WriteCheck, ProviderError>;
    fn begin_upload(
        &self,
        actor: &FilesActor,
        t: &FileWriteTarget,
    ) -> Result<FileUploadSink, ProviderError>;
    fn finish_upload(
        &self,
        actor: &FilesActor,
        t: &FileWriteTarget,
        h: FileUploadHandle,
    ) -> Result<ClientFileWriteResult, ProviderError>;
    fn abort_upload(&self, h: FileUploadHandle);
    fn mkdir(
        &self,
        actor: &FilesActor,
        r: &FilesMkdir,
    ) -> Result<ClientFileMutationResult, ProviderError>;
    fn move_items(
        &self,
        actor: &FilesActor,
        items: &[FilesMoveItem],
    ) -> Result<ClientFileMutationResult, ProviderError>;
    fn delete(
        &self,
        actor: &FilesActor,
        r: &FilesDelete,
    ) -> Result<ClientFileMutationResult, ProviderError>;
    fn restore(
        &self,
        actor: &FilesActor,
        r: &FilesRestore,
    ) -> Result<ClientFileMutationResult, ProviderError>;
    fn save_version(
        &self,
        actor: &FilesActor,
        r: &FilesSaveVersion,
    ) -> Result<ClientFileVersionResult, ProviderError>;
    fn commit_external(
        &self,
        actor: &FilesActor,
        items: &[FilesExternalItem],
    ) -> Result<ClientFileMutationResult, ProviderError>;
    /// R6: disk/operator body is OSS-5. Default answers unavailable so the route stays registered.
    fn copy_items(
        &self,
        actor: &FilesActor,
        items: &[FilesCopyItem],
    ) -> Result<ClientFileMutationResult, ProviderError> {
        let _ = (actor, items);
        Err(ProviderError::Unavailable("copy".into()))
    }
    /// R2b: operator body is OSS-8. Default answers unavailable so the route stays registered.
    fn commit_batch(
        &self,
        actor: &FilesActor,
        r: &FilesCommitBatch,
    ) -> Result<ClientFileMutationResult, ProviderError> {
        let _ = (actor, r);
        Err(ProviderError::Unavailable("commit-batch".into()))
    }
}

pub trait SecretsAdminProvider: Send + Sync {
    fn mode(&self) -> Result<ClientSecretsMode, ProviderError>;
    fn set_mode(
        &self,
        request: &ClientSetSecretsModeRequest,
    ) -> Result<ClientSecretsMode, ProviderError>;
}

/// An interior-mutable provider slot: `None` until the composition root injects a concrete adapter.
pub type ProviderSlot<T> = Arc<RwLock<Option<Arc<T>>>>;
pub type RunProviderSlot = ProviderSlot<dyn RunControlProvider>;
pub type ContextProviderSlot = ProviderSlot<dyn crate::context::ContextInspectProvider>;
pub type MessagingProviderSlot = ProviderSlot<dyn MessagingProvider>;
pub type ToolsProviderSlot = ProviderSlot<dyn ToolsProvider>;
pub type AgentProviderSlot = ProviderSlot<dyn AgentAdminProvider>;
pub type CostProviderSlot = ProviderSlot<dyn CostProvider>;
pub type PackProviderSlot = ProviderSlot<dyn PackAdminProvider>;
pub type EntityProviderSlot = ProviderSlot<dyn EntityProvider>;
pub type ProviderAdminSlot = ProviderSlot<dyn ProviderAdminProvider>;
pub type SecretsProviderSlot = ProviderSlot<dyn SecretsAdminProvider>;
pub type GitProviderSlot = ProviderSlot<dyn GitHistoryProvider>;
pub type FilesProviderSlot = ProviderSlot<dyn FilesProvider>;
pub type ExecutionsProviderSlot = ProviderSlot<dyn ExecutionsAdminProvider>;
pub type ConversationProviderSlot = ProviderSlot<dyn ConversationProvider>;
pub type WebhookDispatchSlot = ProviderSlot<dyn WebhookDispatchPort>;

/// Agent conversation timeline, turn tool detail & semantic topics provider (`CONTRACT-263`).
pub trait ConversationProvider: Send + Sync {
    fn query_conversation(
        &self,
        agent_id: &str,
        request: &ClientConversationQueryRequest,
        cursor_codec: Option<&dyn ClientCursorCodec>,
        leak_detector: Option<&dyn LeakDetector>,
    ) -> Result<ClientConversationPage, ProviderError>;

    fn turn_detail(
        &self,
        agent_id: &str,
        request: &ClientConversationTurnDetailRequest,
        leak_detector: Option<&dyn LeakDetector>,
    ) -> Result<ClientConversationTurnDetail, ProviderError>;

    fn list_topics(
        &self,
        agent_id: &str,
        leak_detector: Option<&dyn LeakDetector>,
    ) -> Result<ClientConversationTopicList, ProviderError>;

    fn rename_topic(
        &self,
        agent_id: &str,
        task_id: &str,
        request: &ClientRenameTopicRequest,
        leak_detector: Option<&dyn LeakDetector>,
    ) -> Result<ClientConversationTopic, ProviderError>;
}

/// Orthogonal 4-axis Agent-owned executions provider (`CONTRACT-262`).
pub trait ExecutionsAdminProvider: Send + Sync {
    fn list_agent_executions(&self, agent_id: &str) -> Result<ClientExecutionList, ProviderError>;
    fn query_executions(
        &self,
        query: &ClientExecutionQueryRequest,
    ) -> Result<ClientExecutionList, ProviderError>;
    fn get_execution(&self, execution_id: &str) -> Result<ClientExecutionDetail, ProviderError>;
    fn create_execution(
        &self,
        agent_id: &str,
        request: &ClientCreateExecutionRequest,
    ) -> Result<ClientExecutionDetail, ProviderError>;
    fn update_execution(
        &self,
        execution_id: &str,
        request: &ClientUpdateExecutionRequest,
    ) -> Result<ClientExecutionDetail, ProviderError>;
    fn control_execution(
        &self,
        execution_id: &str,
        action: advance_shared_types::execution::ExecutionControlAction,
        reason: Option<&str>,
    ) -> Result<ClientExecutionDetail, ProviderError>;
    fn delete_execution(
        &self,
        execution_id: &str,
    ) -> Result<ClientExecutionDeleteResult, ProviderError>;
}

/// Transport-level inbound webhook authentication & trigger dispatch port (`/webhooks/{execution_id}`
/// and `/client/webhooks/{execution_id}`). External webhook senders authenticate via HMAC-SHA256
/// `x-signature` resolved against `cap-secrets` `secret_ref`, without a Client API browser session.
pub trait WebhookDispatchPort: Send + Sync {
    fn handle_webhook<'a>(
        &'a self,
        execution_id: &'a str,
        signature_header: Option<&'a str>,
        body: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = u16> + Send + 'a>>;
}
/// m020-s3: event provider / leak detector / cursor codec slots.
pub type EventProviderSlot = ProviderSlot<dyn ClientEventProvider>;
pub type LeakDetectorSlot = ProviderSlot<dyn LeakDetector>;
pub type CursorCodecSlot = ProviderSlot<dyn ClientCursorCodec>;
pub type BoundGrantProviderSlot = ProviderSlot<dyn BoundGrantApprovalPort>;
pub type BoundHistoryProviderSlot = ProviderSlot<dyn BoundHistoryReadPort>;
pub type ObservationRedactorSlot = ProviderSlot<SensitiveObservationRedactor>;
pub type UnboundHistoryProviderSlot = ProviderSlot<dyn UnboundHistoryReadPort>;
pub type PendingGrantListSlot = ProviderSlot<dyn PendingGrantListPort>;
/// Read a provider out of its slot (cloning the `Arc` and releasing the lock before the call), or a
/// `module_unavailable` denial when the slot is empty. This is the ONLY absence discriminator.
pub fn provider_or_unavailable<T: ?Sized>(slot: &ProviderSlot<T>) -> Result<Arc<T>, ClientError> {
    let guard = slot.read().unwrap_or_else(|e| e.into_inner());
    guard
        .as_ref()
        .map(Arc::clone)
        .ok_or_else(|| ClientError::new(ClientErrorCode::ModuleUnavailable, "provider not wired"))
}

/// Same as [`provider_or_unavailable`] with an exact static absence message (event path D8).
pub(crate) fn provider_or_unavailable_msg<T: ?Sized>(
    slot: &ProviderSlot<T>,
    message: &'static str,
) -> Result<Arc<T>, ClientError> {
    let guard = slot.read().unwrap_or_else(|e| e.into_inner());
    guard
        .as_ref()
        .map(Arc::clone)
        .ok_or_else(|| ClientError::new(ClientErrorCode::ModuleUnavailable, message))
}

#[cfg(test)]
mod module_001_ac32_tests {
    use super::*;

    #[test]
    fn module_001_ac32_process_forbidden_is_module_unavailable_with_detail() {
        let inner = "agent-cli: process_forbidden: this host forbids child processes (agent-cli)";
        let err = ProviderError::ProcessForbidden(inner.into()).into_client_error();
        assert_eq!(err.code, ClientErrorCode::ModuleUnavailable);
        assert_eq!(err.message, "provider unavailable");
        assert_eq!(err.details, [PROCESS_FORBIDDEN_DETAIL]);
        assert!(!err.message.contains(inner));
    }

    #[test]
    fn provider_setting_refusals_are_invalid_request_with_their_detail() {
        for detail in PROVIDER_SETTING_DETAILS {
            let err = ProviderError::InvalidRequest((*detail).into()).into_client_error();
            assert_eq!(err.code, ClientErrorCode::InvalidRequest);
            assert_eq!(err.message, "invalid request");
            assert_eq!(err.details, [*detail]);
        }
        // Any other inner string stays undisclosed.
        let err = ProviderError::InvalidRequest(
            "generate-timeout-secs must be from 5 to 900 seconds (got 4)".into(),
        )
        .into_client_error();
        assert_eq!(err.code, ClientErrorCode::InvalidRequest);
        assert!(err.details.is_empty());
        assert_eq!(
            PROVIDER_SETTING_DETAILS,
            [
                "invalid_generate_timeout",
                "generate_timeout_unsupported",
                "invalid_reasoning_effort",
                "reasoning_effort_unsupported",
                "invalid_system_messages",
                "system_messages_unsupported"
            ]
        );
    }

    #[test]
    fn too_many_entries_is_invalid_state_with_detail() {
        let err = ProviderError::InvalidState(TOO_MANY_ENTRIES_DETAIL.into()).into_client_error();
        assert_eq!(err.code, ClientErrorCode::InvalidState);
        assert_eq!(
            err.message,
            "operation not valid for the resource's current state"
        );
        assert_eq!(err.details, [TOO_MANY_ENTRIES_DETAIL]);
    }
}
