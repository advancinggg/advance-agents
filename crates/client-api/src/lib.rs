//! MODULE-020 client-api foundation slice (m020-s1).
//!
//! A **transport-agnostic** implementation of the public Client API contract surfaces:
//! - **CONTRACT-190** `PublicClientApi` — [`ClientEnvelope`] (data-XOR-error), deterministic
//!   error codes, list cursor pagination, reserve-before-execute idempotency, and
//!   `unsupported_api_version` fail-closed.
//! - **CONTRACT-193** `ClientSessionAuth` — sessions (login/refresh/logout), single-operator
//!   local-first bootstrap, CSRF for browser mutations, same-origin/CORS policy, and
//!   loopback-only default bind (enforced at admission).
//! - **CONTRACT-192** `ClientSdkContract` — a schemars-derived JSON schema, a schema-hash
//!   manifest, and conformance vectors (see [`schema`]).
//!
//! [`transport`] is the thin public HTTP/WebSocket adapter: it maps sockets into the same
//! request pipeline and serves the embedded Web Console without importing owner-module internals.
//! Provider-backed endpoint families (runs/messages/grants) and the CONTRACT-191 event
//! stream/history sync facade remain transport-independent.

pub mod agents;
pub mod api;
pub mod audit;
pub mod auth;
pub mod clock;
pub mod compat;
pub mod config;
pub mod context;
pub mod contractors;
pub mod conversation;
pub mod costs;
pub mod cursor;
pub mod deltas;
pub mod durable_idempotency;
pub mod entities;
pub mod envelope;
pub mod events;
pub mod executions;
pub mod families;
pub mod file_ticket;
pub mod files;
pub(crate) mod files_raw;
pub mod git;
pub mod idempotency;
// The foreground re-verification proof of an in-process listener (transport-internal).
mod listener_proof;
pub mod messages;
pub mod packs;
pub mod pagination;
pub mod projection;
pub mod provider;
pub mod provider_admin;
pub mod providers;
pub mod request;
pub mod routes;
pub mod runs;
pub mod schema;
pub mod secrets_admin;
pub mod session;
pub mod tools;
pub mod transport;
pub mod version;

pub use agents::{
    AgentControlAction, ClientAgentActivityState, ClientAgentCapability, ClientAgentConfig,
    ClientAgentControlRequest, ClientAgentControlResult, ClientAgentDeclaredChild,
    ClientAgentDeleteResult, ClientAgentDetail, ClientAgentLlm, ClientAgentSummary,
    ClientAgentTemplate, ClientAgentsMd, ClientCreateAgentRequest, ClientDeleteAgentRequest,
    ClientSetAgentsMdRequest, ClientStopAgentRequest, ClientUpdateAgentRequest,
};
pub use api::{ClientApi, ClientMutationContext, HandlerCtx, HandlerResponse, HandlerSpec};
pub use audit::{AuditEvent, AuditSink, NoopSink};
pub use clock::{Clock, SystemClock};
pub use config::{ClientApiConfig, SessionAdmission};
pub use context::{
    ClientContextAssembly, ClientContextEmbedding, ClientContextHistory, ClientContextIndex,
    ClientContextRecall, ClientContextRouting, ClientContextSection, ClientContextSnapshot,
    ClientContextTierTokens, ContextInspectProvider, CONTEXT_TOKEN_ESTIMATE,
};
pub use contractors::{
    map_contractor_error, register_contractors_family, ContractorsProvider,
    PATH_CONTRACTORS_APPROVALS, PATH_CONTRACTORS_JOBS, PATH_CONTRACTORS_JOBS_COMMISSION,
    PATH_CONTRACTORS_RECIPES, PATH_CONTRACTORS_SETTINGS, PATH_CONTRACTORS_SETTINGS_UPDATE,
    TPL_CONTRACTORS_APPROVAL_DECIDE, TPL_CONTRACTORS_JOB_CANCEL, TPL_CONTRACTORS_JOB_FOLLOW_UP,
    TPL_CONTRACTORS_JOB_GET, TPL_CONTRACTORS_JOB_IMPORT, TPL_CONTRACTORS_JOB_READ_DELIVERABLE,
    TPL_CONTRACTORS_VENDOR_INSTALL, TPL_CONTRACTORS_VENDOR_INSTALL_STATUS,
    TPL_CONTRACTORS_VENDOR_SIGN_IN, TPL_CONTRACTORS_VENDOR_SIGN_OUT, TPL_CONTRACTORS_VENDOR_STATUS,
};
pub use conversation::{
    is_safe_topic_task_id, open_conversation_cursor, parse_turn_key, seal_conversation_cursor,
    ClientConversationPage, ClientConversationQueryRequest, ClientConversationReplyRef,
    ClientConversationToolCallDetail, ClientConversationToolPreview, ClientConversationTopic,
    ClientConversationTopicList, ClientConversationTurn, ClientConversationTurnDetail,
    ClientConversationTurnDetailRequest, ClientConversationTurnStep, ClientConversationUsage,
    ClientRenameTopicRequest, DEFAULT_CONVERSATION_PAGE_LIMIT, MAX_CONVERSATION_PAGE_LIMIT,
};
pub use costs::{
    ClientAgentCostEntry, ClientAgentCostList, ClientAgentCostReport, ClientCostQuery,
    ClientCostTotals, ClientCostWindow, ClientProviderCostEntry, ClientProviderCostList,
    ClientProviderCostReport, ValidatedCostWindow,
};
pub use cursor::{
    AeadClientCursorCodec, ClientCursorCodec, CursorClock, CursorEntropy, CursorKeyCustody,
    ExtensionSealDomain, MemoryCursorKeyCustody, OpenedSeal, OsCursorEntropy, SealPurpose,
    SystemCursorClock, SEAL_TAG_FILE_TICKET,
};
pub use deltas::{
    open_delta_cursor, resolve_stream_request, seal_delta_cursor, DeltaCompletedMatchSweep,
    DeltaEndCanGrow, DeltaHoldSplit, DeltaObserver, DeltaPumpExit, DeltaPumpExitObserver,
    DeltaSubscriberPermit, DeltaTiming, HubEvent, LlmDeltaCursor, LlmDeltaHub, LlmDeltaItem,
    LlmDeltaPage, LlmDeltaStreamRequest, LlmDeltaTerminal, LlmDeltaUsage, LlmDeltaWirePage,
    ReauthDeadline, DELTA_CURSOR_STREAM_DOMAIN, LLM_DELTA_ABSENT_NOTE,
};
pub use entities::{
    ClientAspect, ClientAspectField, ClientAspectFieldDisplay, ClientAspectOperation,
    ClientAspectOrderKey, ClientAspectQuery, ClientAspectValueDisplay, ClientAspectView,
    ClientEntityAgentRequest, ClientEntityApplyRequest, ClientEntityCreateRequest,
    ClientEntityFilter, ClientEntityPage, ClientEntityPatchRequest, ClientEntityQueryRequest,
    ClientEntityRow, ClientEntityTarget, ClientEntityWindow, ClientNamedQuery, ClientOrderKey,
    ClientPatchOp, ClientPatchSet, ClientPatchUnset, ClientSchema,
};
pub use envelope::{ClientEnvelope, ClientError, ClientErrorCode, ClientWarning, API_VERSION};
pub use events::{
    stream_id_for_filter, ClientEvent, ClientEventCursor, ClientEventFilter, ClientEventPage,
    ClientEventPriority, ClientEventProvider, ClientEventStreamRequest, ClientEventsRequest,
    ClientScalar, EventConcurrency, NormalizedEventFilter, RawEventRow,
};
pub use executions::{
    ClientCreateExecutionRequest, ClientExecutionControlRequest, ClientExecutionDeleteResult,
    ClientExecutionDetail, ClientExecutionList, ClientExecutionQueryRequest,
    ClientExecutionSummary, ClientUpdateExecutionRequest,
};
pub use families::{
    ClientFamilyRegistrar, DuplicateOf, ExtensionBudgetStats, ExtensionCursorCodec,
    ExtensionFamilies, ExtensionRouteEvent, ExtensionRouteGate, ExtensionRouteHooks,
    ExtensionRouteInfo, ExtensionServiceParts, ExtensionServices, FamilyBudget,
    NoExtensionRouteHooks, PathDefect, PollEmit, PollStreamDefect, PollStreamSpec, ResponseScan,
    RouteBook, RouteOptions, RouteRefusal, RouteRefusalReason,
};
pub use files::{
    ClientFileChange, ClientFileCommit, ClientFileCommitBatchRequest,
    ClientFileCommitExternalRequest, ClientFileCopyItem, ClientFileCopyRequest,
    ClientFileDeleteItem, ClientFileDeleteRequest, ClientFileEntry, ClientFileExternalItem,
    ClientFileList, ClientFileMkdirRequest, ClientFileMoveItem, ClientFileMoveRequest,
    ClientFileMutationResult, ClientFileReadTicketRequest, ClientFileRestoreItem,
    ClientFileRestoreRequest, ClientFileSaveVersionRequest, ClientFileSearchResult, ClientFileStat,
    ClientFileTicket, ClientFileVersionResult, ClientFileWriteResult, ClientFileWriteTicketRequest,
    FilesPath, PathUse,
};
pub use git::{
    ClientGitCheckpointEntry, ClientGitCheckpointList, ClientGitCommitDetail, ClientGitCommitEntry,
    ClientGitCommitFile, ClientGitCommitLabel, ClientGitCommitPage,
    ClientGitCreateCheckpointRequest, ClientGitFileAt, ClientGitFileHistory, ClientGitFileVersion,
    ClientGitRollbackResult, ClientGitStatus, GitHistoryReaderProvider, ValidatedGitCommitQuery,
};
pub use messages::{
    ClientMessageAck, ClientMessageReplyInput, ClientMessageStatus, ClientSendMessageRequest,
    FAILURE_CLASS_AGENT_ERROR, FAILURE_CLASS_PROVIDER_ERROR,
};
pub use packs::{
    ClientPackApplyRequest, ClientPackApplyResult, ClientPackDetail, ClientPackInstallRequest,
    ClientPackInstallResult, ClientPackList, ClientPackProvide, ClientPackSummary,
    ClientPackUninstallResult,
};
pub use pagination::{Cursor, Page};
pub use provider::{
    provider_or_unavailable, AgentAdminProvider, ConversationProvider, CostProvider,
    EntityProvider, ExecutionsAdminProvider, FilesProvider, GitHistoryProvider, MessagingProvider,
    PackAdminProvider, ProviderAdminProvider, ProviderError, RunControlProvider,
    SecretsAdminProvider, ToolsProvider, WebhookDispatchPort, AUTH_SOURCE_MISMATCH_DETAIL,
    GENERATE_TIMEOUT_UNSUPPORTED_DETAIL, INVALID_GENERATE_TIMEOUT_DETAIL,
    INVALID_REASONING_EFFORT_DETAIL, INVALID_SYSTEM_MESSAGES_DETAIL, PROCESS_FORBIDDEN_DETAIL,
    PROVIDER_SETTING_DETAILS, REASONING_EFFORT_UNSUPPORTED_DETAIL,
    SYSTEM_MESSAGES_UNSUPPORTED_DETAIL, TOO_MANY_ENTRIES_DETAIL, UNKNOWN_PROVIDER_DETAIL,
};
pub use provider_admin::{
    ClientCreateProviderRequest, ClientProviderCost, ClientProviderDeleteResult, ClientProviderKey,
    ClientProviderKeyResult, ClientProviderList, ClientProviderPreflightResult,
    ClientProviderRateLimit, ClientProviderRetry, ClientProviderSidecar, ClientProviderSummary,
    ClientSetProviderKeyRequest, ClientUpdateProviderRequest, ProviderAdminOutcome,
    ProviderAdminWarning,
};
pub use providers::grants::scan_client_text;
pub use providers::grants::{
    BoundGrantApprovalPort, BoundGrantMutation, BoundMutationOutcome, ClientCapParam,
    ClientGrantApproveRequest, ClientGrantDecision, ClientGrantDenyRequest,
    ClientGrantNarrowRequest, ClientGrantRevokeRequest, ClientGrantRevokeResult, ClientGrantTtl,
    ClientPendingGrant, ClientPresetApplyRequest, ClientPresetApplyResult, PendingGrantListPort,
    ProviderClientDoneReceipt, ProviderMutationRecovery, ProviderPrepareOutcome,
};
pub use providers::history::{
    BoundHistoryPage, BoundHistoryReadPort, ClientHistoryEntry, ClientHistoryResponse,
    UnboundHistoryEntry, UnboundHistoryReadPort,
};
pub use request::{ClientRequest, Method};
pub use routes::RouteTableEntry;
pub use runs::{ClientAgentTreeNode, ClientRunMutation, ClientRunSummary};
pub use secrets_admin::{ClientSecretsMode, ClientSetSecretsModeRequest};
pub use session::{ClientSession, Platform, Principal, Scope};
pub use tools::{ClientMcpEntry, ClientSkillEntry, ClientToolEntry, ClientToolInventory};
pub use transport::{
    client_api_router, ClientApiServer, RetiredClientApiServer, ShutdownIngress, CLIENT_WS_PROTOCOL,
};
