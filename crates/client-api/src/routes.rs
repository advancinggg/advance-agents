//! CONTRACT-190 — the in-scope route table.
//!
//! The foundation slice serves the session family (login/refresh/logout) + `/client/health` as
//! LIVE handlers. Provider-backed families (runs/messages/tools/events/grants/history) are all
//! routed here; only `devices` is not routed — an unrecognized path resolves to `unknown_route`
//! with no provider call.

use crate::request::Method;
use crate::session::Scope;

pub const PATH_LOGIN: &str = "/client/session/login";
pub const PATH_REFRESH: &str = "/client/session/refresh";
pub const PATH_LOGOUT: &str = "/client/session/logout";
pub const PATH_HEALTH: &str = "/client/health";

/// A session-family operation (handled specially — these establish/mutate the session itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOp {
    Login,
    Refresh,
    Logout,
}

/// Classify a request as a session-family op, if it is one.
pub fn session_op(method: Method, path: &str) -> Option<SessionOp> {
    match (method, path) {
        (Method::Post, PATH_LOGIN) => Some(SessionOp::Login),
        (Method::Post, PATH_REFRESH) => Some(SessionOp::Refresh),
        (Method::Post, PATH_LOGOUT) => Some(SessionOp::Logout),
        _ => None,
    }
}

/// The resource family for a path (used for idempotency scoping + audit labels). Returns the
/// first segment after `/client/` (e.g. `session`, `health`, `runs`) without a `:verb` suffix,
/// so a collection-level action (`/client/entities:query`, `/client/packs:install`) and its
/// templated siblings (`/client/entities/{id}:patch`, `/client/runs/{id}:pause`) share one
/// family and mutation idempotency scoping is unaffected by the route shape.
pub fn family_of(path: &str) -> String {
    let trimmed = path.strip_prefix("/client/").unwrap_or(path);
    let seg = trimmed
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    if seg.is_empty() {
        "root".to_string()
    } else {
        seg.to_string()
    }
}

// ── m020-s2 provider-family paths ─────────────────────────────────────────────────────────────

/// Exact (non-templated) provider-family paths.
pub const PATH_RUNS: &str = "/client/runs";
pub const PATH_RUNS_TREE: &str = "/client/runs/tree";
pub const PATH_MESSAGES: &str = "/client/messages";
pub const PATH_TOOLS: &str = "/client/tools";
/// m020-s3 CONTRACT-191 historical query (GET, body/null DTO).
pub const PATH_EVENTS: &str = "/client/events";
/// m020-s3 CONTRACT-191 stream poll facade (GET, body/null DTO).
pub const PATH_EVENTS_STREAM: &str = "/client/events/stream";
pub const PATH_GRANTS_PENDING: &str = "/client/grants/pending";
/// Tee T2 (CONTRACT-235) LLM token-delta WebSocket subscription route.
pub const PATH_LLM_DELTAS_STREAM: &str = "/client/llm/deltas/stream";
/// Transport-only stream paths. An extension registrar may not claim these exact paths.
pub const TRANSPORT_STREAM_PATHS: &[&str] = &[PATH_EVENTS_STREAM, PATH_LLM_DELTAS_STREAM];
/// Agents family (CONTRACT-190): list (GET) / create (POST).
pub const PATH_AGENTS: &str = "/client/agents";
/// Agents family: the templates a create may reference (GET). Its own family so an agent literally
/// named `templates` can never shadow it.
pub const PATH_AGENT_TEMPLATES: &str = "/client/agent-templates";
/// Packs family (pack lanes follow-up): installed packs (GET) / install (POST).
pub const PATH_PACKS: &str = "/client/packs";
pub const PATH_PACK_INSTALL: &str = "/client/packs:install";
/// Costs family (lane cost-attribution): per-agent / per-provider LLM spend (GET, body/null DTO).
pub const PATH_COSTS_AGENTS: &str = "/client/costs/agents";
pub const PATH_COSTS_PROVIDERS: &str = "/client/costs/providers";
/// Templated provider-family route patterns (see [`RoutePattern`]).
pub const TPL_RUN_PAUSE: &str = "/client/runs/{run_id}:pause";
pub const TPL_RUN_RESUME: &str = "/client/runs/{run_id}:resume";
pub const TPL_RUN_CANCEL: &str = "/client/runs/{run_id}:cancel";
pub const TPL_MESSAGE_GET: &str = "/client/messages/{message_id}";
pub const TPL_GRANT_APPROVE: &str = "/client/grants/pending/{request_id}:approve";
pub const TPL_GRANT_DENY: &str = "/client/grants/pending/{request_id}:deny";
pub const TPL_GRANT_NARROW: &str = "/client/grants/pending/{request_id}:narrow";
pub const TPL_GRANT_REVOKE: &str = "/client/grants/{grant_id}:revoke";
pub const TPL_PRESET_APPLY: &str = "/client/presets/{preset}:apply";
pub const TPL_TASK_HISTORY: &str = "/client/tasks/{task_id}/history";
pub const TPL_RUN_HISTORY: &str = "/client/runs/{run_id}/history";
/// Agents family templated routes: read one agent, update it, delete it, or control its live turn/activity.
pub const TPL_AGENT_GET: &str = "/client/agents/{agent_id}";
pub const TPL_AGENT_UPDATE: &str = "/client/agents/{agent_id}:update";
pub const TPL_AGENT_DELETE: &str = "/client/agents/{agent_id}:delete";
pub const TPL_AGENT_STOP: &str = "/client/agents/{agent_id}:stop";
pub const TPL_AGENT_PAUSE: &str = "/client/agents/{agent_id}:pause";
pub const TPL_AGENT_RESUME: &str = "/client/agents/{agent_id}:resume";
/// Read the agent's `.agent/AGENTS.md` (GET). Its own template so it cannot collide with
/// `TPL_AGENT_GET` (segment count differs).
pub const TPL_AGENT_AGENTS_MD: &str = "/client/agents/{agent_id}/agents-md";
/// Replace the agent's `.agent/AGENTS.md` (POST mutation).
pub const TPL_AGENT_SET_AGENTS_MD: &str = "/client/agents/{agent_id}:set-agents-md";
/// The agent's latest assembled context (tiers / sections / budget / recall), GET. Same
/// segment count as `TPL_AGENT_AGENTS_MD`; the literal third segment disambiguates.
pub const TPL_AGENT_CONTEXT: &str = "/client/agents/{agent_id}/context";
/// Conversation timeline, turn detail & semantic topics (`CONTRACT-263`, under `agents`).
pub const TPL_AGENT_CONVERSATION_QUERY: &str = "/client/agents/{agent_id}/conversation:query";
pub const TPL_AGENT_CONVERSATION_TURN_DETAIL: &str =
    "/client/agents/{agent_id}/conversation/turn:detail";
pub const TPL_AGENT_TOPICS: &str = "/client/agents/{agent_id}/topics";
pub const TPL_AGENT_TOPIC_RENAME: &str = "/client/agents/{agent_id}/topics/{task_id}:rename";
/// Packs family templated routes: one installed pack (`{name}@{version}`), uninstall it.
pub const TPL_PACK_GET: &str = "/client/packs/{pack_id}";
pub const TPL_PACK_UNINSTALL: &str = "/client/packs/{pack_id}:uninstall";
/// Run one of an installed pack's workflows (body: `{ "workflow": "<name>" }`).
pub const TPL_PACK_APPLY: &str = "/client/packs/{pack_id}:apply";
/// Costs family templated routes: one agent's / one provider's report.
pub const TPL_COSTS_AGENT_GET: &str = "/client/costs/agents/{agent_id}";
pub const TPL_COSTS_PROVIDER_GET: &str = "/client/costs/providers/{provider_id}";
/// Providers family (lane providers-family): list (GET) / create (POST).
pub const PATH_PROVIDERS: &str = "/client/providers";
/// Providers family templated routes: one entry, update, delete, key set/clear, preflight, select.
pub const TPL_PROVIDER_GET: &str = "/client/providers/{provider_id}";
pub const TPL_PROVIDER_UPDATE: &str = "/client/providers/{provider_id}:update";
pub const TPL_PROVIDER_DELETE: &str = "/client/providers/{provider_id}:delete";
pub const TPL_PROVIDER_SET_KEY: &str = "/client/providers/{provider_id}:set-key";
pub const TPL_PROVIDER_CLEAR_KEY: &str = "/client/providers/{provider_id}:clear-key";
pub const TPL_PROVIDER_PREFLIGHT: &str = "/client/providers/{provider_id}:preflight";
pub const TPL_PROVIDER_SELECT: &str = "/client/providers/{provider_id}:select";
pub const TPL_PROVIDER_USAGE: &str = "/client/providers/{provider_id}/usage";
/// Providers family sign-in routes (an `auth_source: chatgpt-oauth` entry): start a browser
/// sign-in, read the sign-in state, cancel a pending attempt, sign out.
pub const TPL_PROVIDER_SIGN_IN: &str = "/client/providers/{provider_id}:sign-in";
pub const TPL_PROVIDER_SIGN_IN_STATUS: &str = "/client/providers/{provider_id}/sign-in";
pub const TPL_PROVIDER_SIGN_IN_CANCEL: &str = "/client/providers/{provider_id}:sign-in-cancel";
pub const TPL_PROVIDER_SIGN_OUT: &str = "/client/providers/{provider_id}:sign-out";
/// Secrets family: the home's secrets mode (GET)
/// and the mode switch (POST). Its own family (`secrets`); no templated routes.
pub const PATH_SECRETS_MODE: &str = "/client/secrets/mode";
pub const PATH_SECRETS_SET_MODE: &str = "/client/secrets:set-mode";
/// Git family (workspace history): status / linear commits / checkpoints (GET).
pub const PATH_GIT_STATUS: &str = "/client/git/status";
pub const PATH_GIT_COMMITS: &str = "/client/git/commits";
pub const TPL_GIT_COMMIT_DETAIL: &str = "/client/git/commits/{sha}";
pub const PATH_GIT_CHECKPOINTS: &str = "/client/git/checkpoints";
pub const PATH_GIT_FILE_HISTORY: &str = "/client/git/files/history";
pub const PATH_GIT_FILE_AT: &str = "/client/git/files/content";
pub const PATH_GIT_CHECKPOINT_CREATE: &str = "/client/git/checkpoints:create";
/// Rollback one `checkpoint/{agent_id}/{label}` tag (POST mutation).
pub const TPL_GIT_CHECKPOINT_ROLLBACK: &str = "/client/git/checkpoints/{agent_id}/{label}:rollback";
/// Files family (vault working tree): browse / stat / search (GET).
pub const PATH_FILES_ENTRIES: &str = "/client/files/entries";
pub const PATH_FILES_STAT: &str = "/client/files/stat";
pub const PATH_FILES_SEARCH: &str = "/client/files/search";
/// Files family ticket mints (explicit POST reads).
pub const PATH_FILES_READ_TICKET: &str = "/client/files:read-ticket";
pub const PATH_FILES_WRITE_TICKET: &str = "/client/files:write-ticket";
/// Files family mutations (one user commit per call).
pub const PATH_FILES_MKDIR: &str = "/client/files:mkdir";
pub const PATH_FILES_MOVE: &str = "/client/files:move";
pub const PATH_FILES_DELETE: &str = "/client/files:delete";
pub const PATH_FILES_RESTORE: &str = "/client/files:restore";
pub const PATH_FILES_SAVE_VERSION: &str = "/client/files:save-version";
pub const PATH_FILES_COMMIT_EXTERNAL: &str = "/client/files:commit-external";
/// R6: copy / duplicate (disk/operator body is OSS-5; the port may answer unavailable).
pub const PATH_FILES_COPY: &str = "/client/files:copy";
pub const PATH_FILES_COMMIT_BATCH: &str = "/client/files:commit-batch";
/// Transport-owned raw byte route (GET/HEAD/PUT). NOT a `ClientApi` route: `handle()` answers
/// `unknown_route` for it and `route_table()` does not list it. Its audit path is the template
/// itself, so a ticket never reaches an audit label.
pub const TPL_FILES_RAW: &str = "/client/files/raw/{ticket}";
/// Transport-owned routes that are not `ClientApi` routes: (methods, template).
pub const TRANSPORT_OWNED_ROUTES: &[(&[&str], &str)] = &[(&["GET", "HEAD", "PUT"], TPL_FILES_RAW)];
/// Schema family (entity-data lane E3): the merged meta-schema (GET). Its own family.
pub const PATH_SCHEMA: &str = "/client/schema";
/// Entities family: query (a POST read) and create (POST mutation).
pub const PATH_ENTITIES_QUERY: &str = "/client/entities:query";
pub const PATH_ENTITIES_CREATE: &str = "/client/entities:create";
/// Entities family templated routes: one row (the agent rides the path — `ClientRequest` has
/// no query string), patch, apply, promote, demote.
pub const TPL_ENTITY_GET: &str = "/client/entities/{agent_id}/{entity_id}";
pub const TPL_ENTITY_PATCH: &str = "/client/entities/{entity_id}:patch";
pub const TPL_ENTITY_APPLY: &str = "/client/entities/{entity_id}:apply";
pub const TPL_ENTITY_PROMOTE: &str = "/client/entities/{entity_id}:promote";
pub const TPL_ENTITY_DEMOTE: &str = "/client/entities/{entity_id}:demote";
/// Executions family (`CONTRACT-262` orthogonal 4-axis Agent-owned Automations & Services).
pub const PATH_EXECUTIONS: &str = "/client/executions";
pub const PATH_EXECUTIONS_QUERY: &str = "/client/executions:query";
pub const TPL_AGENT_EXECUTIONS: &str = "/client/agents/{agent_id}/executions";
pub const TPL_EXECUTION_GET: &str = "/client/executions/{execution_id}";
pub const TPL_EXECUTION_UPDATE: &str = "/client/executions/{execution_id}:update";
pub const TPL_EXECUTION_DELETE: &str = "/client/executions/{execution_id}:delete";
pub const TPL_EXECUTION_PAUSE: &str = "/client/executions/{execution_id}:pause";
pub const TPL_EXECUTION_RESUME: &str = "/client/executions/{execution_id}:resume";
pub const TPL_EXECUTION_RUN: &str = "/client/executions/{execution_id}:run";
pub const TPL_EXECUTION_STOP: &str = "/client/executions/{execution_id}:stop";
pub const TPL_EXECUTION_RESTART: &str = "/client/executions/{execution_id}:restart";
/// One segment of a templated route.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    /// A fixed segment (e.g. `client`, `runs`).
    Literal(String),
    /// `{name}` — matches any non-empty segment, binding `name`.
    Param(String),
    /// `{name}:suffix` — matches `value:suffix` (value non-empty), binding `name` = value.
    ParamSuffix { name: String, suffix: String },
}

/// A templated route pattern (e.g. `/client/runs/{run_id}:pause`, `/client/messages/{message_id}`).
///
/// Matched ONLY after an exact-path miss (see `ClientApi::handle`), so the FROZEN s1 gate order is
/// preserved and s3/s4 can register more templated families the same way. The matcher is
/// segment-structural (no regex), so an over-long path is already bounded by the pre-routing
/// `max_path_len` gate.
#[derive(Debug, Clone)]
pub struct RoutePattern {
    segs: Vec<Seg>,
}

impl RoutePattern {
    /// Parse a template. Per segment: `{name}` → [`Seg::Param`]; `{name}:suffix` →
    /// [`Seg::ParamSuffix`]; anything else → [`Seg::Literal`]. The FULL string is split (no leading-
    /// slash trimming), so the leading empty segment becomes a `Literal("")` a request path must also
    /// carry — i.e. only the canonical `/client/...` form matches (a non-canonical `//client/...` or
    /// slashless `client/...` path does NOT match, so it can never route under a mismatched
    /// idempotency/audit family).
    pub fn parse(template: &str) -> RoutePattern {
        let segs = template
            .split('/')
            .map(|s| {
                if let Some(rest) = s.strip_prefix('{') {
                    if let Some(close) = rest.find('}') {
                        let name = rest[..close].to_string();
                        let after = &rest[close + 1..];
                        return if after.is_empty() {
                            Seg::Param(name)
                        } else {
                            Seg::ParamSuffix {
                                name,
                                suffix: after.to_string(),
                            }
                        };
                    }
                }
                Seg::Literal(s.to_string())
            })
            .collect();
        RoutePattern { segs }
    }

    /// The template text this pattern was parsed from. [`parse`](RoutePattern::parse) is lossless
    /// (every segment keeps its literal text, its parameter name and its suffix), so this renders
    /// the original template back, e.g. `/client/runs/{run_id}:pause`.
    pub fn template(&self) -> String {
        self.segs
            .iter()
            .map(|seg| match seg {
                Seg::Literal(text) => text.clone(),
                Seg::Param(name) => format!("{{{name}}}"),
                Seg::ParamSuffix { name, suffix } => format!("{{{name}}}{suffix}"),
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Match a concrete path, returning the bound `(name, value)` params (in template order) on
    /// success. The FULL path is split (no leading-slash trimming — see [`parse`](RoutePattern::parse)),
    /// so only the canonical `/client/...` form matches. Segment count must match exactly; every
    /// param binds a non-empty value.
    pub fn matches(&self, path: &str) -> Option<Vec<(String, String)>> {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() != self.segs.len() {
            return None;
        }
        let mut params = Vec::new();
        for (seg, part) in self.segs.iter().zip(parts.iter()) {
            match seg {
                Seg::Literal(l) => {
                    if l != part {
                        return None;
                    }
                }
                Seg::Param(name) => {
                    if part.is_empty() {
                        return None;
                    }
                    params.push((name.clone(), (*part).to_string()));
                }
                Seg::ParamSuffix { name, suffix } => {
                    let val = part.strip_suffix(suffix.as_str())?;
                    if val.is_empty() {
                        return None;
                    }
                    params.push((name.clone(), val.to_string()));
                }
            }
        }
        Some(params)
    }
}

/// One registered route, as reported by [`ClientApi::route_table`](crate::ClientApi::route_table).
///
/// Read-only Rust introspection of the gate flags a route was registered with. It is not a wire
/// DTO: it is not part of the CONTRACT-192 schema and is never serialized by the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTableEntry {
    pub method: Method,
    /// The exact path, or the template text of a templated route (e.g.
    /// `/client/runs/{run_id}:pause`).
    pub path: String,
    /// `true` for a templated route (matched only after an exact-path miss).
    pub templated: bool,
    pub requires_session: bool,
    pub is_mutation: bool,
    /// Scopes the session must carry, in registration order (empty = no scope requirement).
    pub required_scopes: Vec<Scope>,
}
