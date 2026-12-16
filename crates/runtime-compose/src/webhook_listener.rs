//! Stage-F obs SLICE 2 — production axum `WebhookSource` (SYS-AC-105).
//!
//! The security core (`verify_webhook`, 413→401→200) and the runnable-run path
//! (production `WasmRunnableHook` + the unified watcher path) are already built;
//! the only missing piece was a live HTTP listener. [`WebhookListener`] is the
//! production impl of `advance_scheduler::hook::WebhookSource`: it binds an HTTP
//! port, validates each POST's HMAC via `verify_webhook`, and on success sends a
//! `TriggerFireEvent{trigger_type: "webhook"}` into the watcher's channel.
//!
//! It is DISTINCT from the channel-adapter `/hooks/{route}` listener
//! (`channels_boot.rs`): a different bind address + a per-trigger `cfg.path` route
//! namespace, so the two never shadow each other.
//!
//! NAMED residuals (out of this slice's scope — see MODULE-014 §3.7):
//! - **multi-webhook**: `WebhookSource::run` is invoked per webhook-triggered
//!   component on the SHARED `Arc<dyn WebhookSource>`; this listener binds its own
//!   addr per `run`, correct for a SINGLE active webhook. Multiple webhook
//!   components on one bind addr collide (bind-in-use → `HookError::Failure`,
//!   surfaced not panicked) — production needs a path-keyed multiplexer.
//! - **DoS hardening** (adversarial W1): like the EXISTING channel `/hooks` listener
//!   (`channels_boot.rs` — `DefaultBodyLimit` + raw `axum::serve`, no tower layers),
//!   this listener bounds per-request memory (1 MiB `DefaultBodyLimit`) but has no
//!   connection-concurrency cap / read-idle timeout (slowloris). That is a project-wide
//!   HTTP-listener-pattern + production-deployment concern (front with a reverse proxy /
//!   tower limits when the listener is wired) — out of this seam's scope.
//! - **replay** (adversarial W3): `verify_webhook` (pre-existing, shipped 2026-06-09)
//!   authenticates body bytes only — no nonce/timestamp freshness. Adding replay
//!   protection is a `verify_webhook` enhancement, not this listener seam.
//! - **persisted secret**: `ComponentRegistry::insert` redacts
//!   `WebhookConfig.secret`, so a persisted webhook materializes with `secret:
//!   None`. The listener FAILS CLOSED on a missing/weak secret (refuses to bind —
//!   no unauthenticated endpoint, defense-in-depth over `verify_webhook`'s
//!   per-request 401), so production wiring MUST re-hydrate the secret before the
//!   listener can serve at all.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use cap_secrets::{CallerDependencyPolicy, SecretStore};
use secrecy::ExposeSecret;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use advance_scheduler::execution_reconciler::WebhookRouteRegistrar;
use advance_scheduler::hook::{HookError, WebhookSource};
use advance_scheduler::trigger_source::TriggerFireEvent;
use advance_scheduler::types::{TriggerContext, WebhookConfig};
use advance_scheduler::webhook_hmac::{
    verify_webhook, MIN_WEBHOOK_SECRET_BYTES, WEBHOOK_MAX_BODY_BYTES,
};
use advance_shared_types::execution::ExecutionId;

use crate::api::log_keys;
use crate::compose_log::LogHandle;

/// HTTP header carrying the hex HMAC-SHA256 signature of the request body.
const SIGNATURE_HEADER: &str = "x-signature";

/// Production axum-backed [`WebhookSource`].
pub struct WebhookListener {
    bind_addr: SocketAddr,
    /// Test-support: reports the bound `SocketAddr` (ephemeral port when binding
    /// `:0`) after a successful bind, so an integration test can POST to it.
    /// `None` in production. Interior mutability because `WebhookSource::run`
    /// takes `&self` while `oneshot::Sender::send` consumes the sender by value.
    ready: Mutex<Option<oneshot::Sender<SocketAddr>>>,
    /// Where a verified webhook that could not fire its trigger is reported
    /// ([`Self::with_log`]; none by default).
    log: LogHandle,
}

impl WebhookListener {
    pub fn new(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            ready: Mutex::new(None),
            log: LogHandle::null(),
        }
    }

    /// Report a verified webhook whose trigger send failed to `log`.
    pub fn with_log(mut self, log: LogHandle) -> Self {
        self.log = log;
        self
    }

    /// Test-support builder: install a one-shot that `run` fires with the bound
    /// address once the listener is up. Production never sets this.
    pub fn with_ready_signal(self, tx: oneshot::Sender<SocketAddr>) -> Self {
        *self.ready.lock().unwrap() = Some(tx);
        self
    }
}

/// axum handler state. `Clone` (required by `State`): `WebhookConfig` is `Clone`,
/// `mpsc::Sender` is `Clone`.
#[derive(Clone)]
struct ListenerState {
    cfg: WebhookConfig,
    tx: mpsc::Sender<TriggerFireEvent>,
    log: LogHandle,
}

/// Reject paths that would panic `axum::Router::route`. A literal webhook path is
/// `/` + plain segment(s); axum 0.8 PANICS on capture/wildcard grammar, so reject
/// any `{` `}` (capture braces), `:` `*` (axum<0.8 / matchit param + wildcard
/// segment starts — still rejected by the 0.8 path-router), and `?` `#` / control
/// / whitespace (query/fragment confusion). Untrusted `cfg.path` → never panic.
fn is_valid_route_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() >= 2
        && path.chars().all(|c| {
            !matches!(c, '{' | '}' | ':' | '*' | '?' | '#') && !c.is_whitespace() && !c.is_control()
        })
}

fn epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn handle_webhook(
    State(state): State<ListenerState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let provided_sig = headers.get(SIGNATURE_HEADER).and_then(|v| v.to_str().ok());
    // 413 (oversized) → 401 (bad/missing sig or weak secret) → Ok.
    if let Err(rejection) = verify_webhook(&state.cfg, &body, provided_sig, WEBHOOK_MAX_BODY_BYTES)
    {
        return StatusCode::from_u16(rejection.http_status())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    }
    // Verified — fire the trigger. Bounded payload: the body is already capped at
    // WEBHOOK_MAX_BODY_BYTES (1 MiB) << the 64 MiB TriggerContext wire cap.
    let event = TriggerFireEvent {
        trigger_type: "webhook",
        trigger_context: Some(TriggerContext {
            event_type: "webhook".to_string(),
            timestamp: epoch_millis(),
            payload: body.to_vec(),
            trigger_chain_id: String::new(),
            chain_depth: 0,
        }),
    };
    match state.tx.send(event).await {
        Ok(()) => StatusCode::OK,
        Err(e) => {
            // Verified but the trigger pipeline is gone (channel closed) → 500.
            state.log.err(
                log_keys::WEBHOOK_TRIGGER_SEND_FAILED,
                format!("advance: webhook verified but trigger send failed: {e}"),
            );
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

#[async_trait]
impl WebhookSource for WebhookListener {
    async fn run(
        &self,
        cfg: WebhookConfig,
        tx: mpsc::Sender<TriggerFireEvent>,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        // (1) Validate cfg.path BEFORE Router::route (axum panics on malformed
        // paths; cfg.path is untrusted and unvalidated at admission).
        if !is_valid_route_path(&cfg.path) {
            return Err(HookError::Failure(format!(
                "webhook listener: invalid route path {:?} (must start with '/', \
                 len >= 2, no capture/wildcard/query chars)",
                cfg.path
            )));
        }
        // (1b) FAIL CLOSED on a missing/weak secret (eval Codex Critical): this is
        // an UNTRUSTED HTTP listener, and `verify_webhook` admits unauthenticated
        // when `cfg.secret` is None (and registry persistence redacts secrets to
        // None). MODULE-014 requires the HTTP listener to demand an explicit
        // secret — so refuse to bind/serve a no-auth webhook rather than expose an
        // unauthenticated endpoint. (Production must re-hydrate the persisted-then-
        // redacted secret BEFORE the listener can serve — named residual.)
        match cfg.secret.as_deref() {
            Some(s) if s.len() >= MIN_WEBHOOK_SECRET_BYTES => {}
            _ => {
                return Err(HookError::Failure(format!(
                    "webhook listener: refusing to serve {:?} without a configured \
                     secret of >= {} bytes (fail-closed — no unauthenticated webhook)",
                    cfg.path, MIN_WEBHOOK_SECRET_BYTES
                )));
            }
        }
        let route = cfg.path.clone();
        let app = Router::new()
            .route(&route, post(handle_webhook))
            .layer(DefaultBodyLimit::max(WEBHOOK_MAX_BODY_BYTES))
            .with_state(ListenerState {
                cfg,
                tx,
                log: self.log.clone(),
            });

        // (2) Bind. Bind/port-in-use → HookError::Failure (NEVER panic the walk).
        let listener = tokio::net::TcpListener::bind(self.bind_addr)
            .await
            .map_err(|e| {
                HookError::Failure(format!(
                    "webhook listener: bind {} failed: {e}",
                    self.bind_addr
                ))
            })?;
        let bound = listener
            .local_addr()
            .map_err(|e| HookError::Failure(format!("webhook listener: local_addr failed: {e}")))?;

        // (3) Report the bound addr to a waiting test (no-op in production).
        if let Some(ready) = self.ready.lock().unwrap().take() {
            let _ = ready.send(bound);
        }

        // (4) Serve until cancelled (graceful shutdown).
        axum::serve(listener, app)
            .with_graceful_shutdown(async move { cancel.cancelled().await })
            .await
            .map_err(|e| HookError::Failure(format!("webhook listener: serve error: {e}")))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 2 Orthogonal Executions — Multiplexed `WebhookRouter` (`CONTRACT-260`)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct RegisteredWebhookRoute {
    execution_id: ExecutionId,
    owner_agent_id: String,
    custom_path: Option<String>,
    secret_ref: String,
    tx: mpsc::Sender<TriggerFireEvent>,
}

#[derive(Default)]
struct WebhookRouteTable {
    by_execution: HashMap<String, RegisteredWebhookRoute>,
    by_custom_path: HashMap<String, String>,
}

/// Multiplexed `WebhookRouter` serving `/webhooks/{execution_id}` and
/// `/client/webhooks/{execution_id}` (plus optional custom path aliases), authenticating
/// dynamically via `cap-secrets` `secret_ref` with constant-time HMAC-SHA256 verification and
/// zero plaintext secrets persisted in `executions.yaml`.
pub struct WebhookRouter {
    table: RwLock<WebhookRouteTable>,
    secret_store: RwLock<Option<Arc<SecretStore>>>,
    secret_policy: RwLock<Option<Arc<dyn CallerDependencyPolicy>>>,
    log: LogHandle,
}

impl Default for WebhookRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl WebhookRouter {
    pub fn new() -> Self {
        Self {
            table: RwLock::new(WebhookRouteTable::default()),
            secret_store: RwLock::new(None),
            secret_policy: RwLock::new(None),
            log: LogHandle::null(),
        }
    }

    pub fn with_secret_store(self, store: Option<Arc<SecretStore>>) -> Self {
        *self.secret_store.write().unwrap_or_else(|e| e.into_inner()) = store;
        self
    }

    pub fn with_secret_policy(self, policy: Option<Arc<dyn CallerDependencyPolicy>>) -> Self {
        *self
            .secret_policy
            .write()
            .unwrap_or_else(|e| e.into_inner()) = policy;
        self
    }

    pub fn with_log(mut self, log: LogHandle) -> Self {
        self.log = log;
        self
    }

    pub fn set_secret_store(&self, store: Option<Arc<SecretStore>>) {
        *self.secret_store.write().unwrap_or_else(|e| e.into_inner()) = store;
    }

    /// Authenticate and dispatch an incoming POST webhook for `execution_id_or_path` (either the
    /// raw `execution_id` or a registered `/webhooks/...` custom path). Returns HTTP status code:
    /// `404` unknown route, `413` body > 1 MiB, `401` missing/invalid `x-signature` or missing/weak
    /// `secret_ref`, `200` trigger enqueued, `500` trigger channel closed.
    pub async fn handle_post(
        &self,
        execution_id_or_path: &str,
        signature_header: Option<&str>,
        body: &[u8],
    ) -> u16 {
        if body.len() > WEBHOOK_MAX_BODY_BYTES {
            return StatusCode::PAYLOAD_TOO_LARGE.as_u16();
        }
        let route = {
            let table = self.table.read().unwrap_or_else(|e| e.into_inner());
            if let Some(r) = table.by_execution.get(execution_id_or_path) {
                Some(r.clone())
            } else if let Some(exec_id) = table.by_custom_path.get(execution_id_or_path) {
                table.by_execution.get(exec_id).cloned()
            } else {
                let normalized = format!("/{}", execution_id_or_path.trim_start_matches('/'));
                table
                    .by_custom_path
                    .get(&normalized)
                    .and_then(|id| table.by_execution.get(id).cloned())
            }
        };
        let Some(route) = route else {
            return StatusCode::NOT_FOUND.as_u16();
        };

        if let Some(policy) = self
            .secret_policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            let bare_owner = route
                .owner_agent_id
                .strip_prefix("agent:")
                .unwrap_or(&route.owner_agent_id);
            let make_ctx = |id: &str| advance_runtime::host_registry::HostCallContext {
                agent_id: id.to_owned(),
                trace_id: String::new(),
                turn_id: None,
                transcript_scope: None,
                capability: "secrets".to_owned(),
                function: "webhook-auth".to_owned(),
                run_id: None,
                iteration: None,
            };
            if !policy.permits(&make_ctx(bare_owner), &route.secret_ref)
                && !policy.permits(&make_ctx(&route.owner_agent_id), &route.secret_ref)
            {
                return StatusCode::UNAUTHORIZED.as_u16();
            }
        }

        let Some(store) = self
            .secret_store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return StatusCode::UNAUTHORIZED.as_u16();
        };

        let resolved = match store.resolve(&route.secret_ref) {
            Ok(s) => s,
            Err(_) => return StatusCode::UNAUTHORIZED.as_u16(),
        };
        let secret_copy = Zeroizing::new(resolved.expose_secret().clone());
        if secret_copy.len() < MIN_WEBHOOK_SECRET_BYTES {
            return StatusCode::UNAUTHORIZED.as_u16();
        }

        let verify_res = {
            let mut cfg = WebhookConfig {
                path: format!("/webhooks/{}", route.execution_id.as_str()),
                secret: Some((*secret_copy).clone()),
            };
            let clean_sig = signature_header.map(|s| s.strip_prefix("sha256=").unwrap_or(s));
            let res = verify_webhook(&cfg, body, clean_sig, WEBHOOK_MAX_BODY_BYTES);
            if let Some(mut s) = cfg.secret.take() {
                zeroize::Zeroize::zeroize(&mut s);
            }
            res
        };
        if let Err(rejection) = verify_res {
            return rejection.http_status();
        }

        let event = TriggerFireEvent {
            trigger_type: "webhook",
            trigger_context: Some(TriggerContext {
                event_type: "webhook".to_string(),
                timestamp: epoch_millis(),
                payload: body.to_vec(),
                trigger_chain_id: uuid::Uuid::new_v4().to_string(),
                chain_depth: 0,
            }),
        };
        match route.tx.send(event).await {
            Ok(()) => StatusCode::OK.as_u16(),
            Err(e) => {
                self.log.err(
                    log_keys::WEBHOOK_TRIGGER_SEND_FAILED,
                    format!(
                        "advance: execution webhook {} verified but trigger send failed: {e}",
                        route.execution_id
                    ),
                );
                StatusCode::INTERNAL_SERVER_ERROR.as_u16()
            }
        }
    }

    /// Build a standalone `axum::Router` serving `POST /webhooks/{execution_id}` and
    /// `POST /client/webhooks/{execution_id}` (plus `POST /webhooks/custom/{*rest}`).
    pub fn axum_router(self: &Arc<Self>) -> Router {
        async fn post_by_id(
            State(router): State<Arc<WebhookRouter>>,
            AxumPath(execution_id): AxumPath<String>,
            headers: HeaderMap,
            body: Bytes,
        ) -> StatusCode {
            let sig = headers.get(SIGNATURE_HEADER).and_then(|v| v.to_str().ok());
            let code = router.handle_post(&execution_id, sig, &body).await;
            StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }

        Router::new()
            .route("/webhooks/{execution_id}", post(post_by_id))
            .route("/client/webhooks/{execution_id}", post(post_by_id))
            .layer(DefaultBodyLimit::max(WEBHOOK_MAX_BODY_BYTES))
            .with_state(Arc::clone(self))
    }
}

impl WebhookRouteRegistrar for WebhookRouter {
    fn register_webhook(
        &self,
        execution_id: &ExecutionId,
        owner_agent_id: &str,
        custom_path: Option<&str>,
        secret_ref: &str,
        tx: mpsc::Sender<TriggerFireEvent>,
    ) -> Result<Vec<String>, String> {
        let trimmed_secret = secret_ref.trim();
        if trimmed_secret.is_empty() {
            return Err("webhook secret_ref must not be empty".to_owned());
        }
        let normalized_custom = match custom_path.map(str::trim).filter(|p| !p.is_empty()) {
            Some(path) => {
                let with_slash = if path.starts_with('/') {
                    path.to_owned()
                } else {
                    format!("/{path}")
                };
                if !is_valid_route_path(&with_slash) {
                    return Err(format!("invalid custom webhook path {with_slash:?}"));
                }
                Some(with_slash)
            }
            None => None,
        };

        let mut table = self.table.write().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = table.by_execution.remove(execution_id.as_str()) {
            if let Some(old_custom) = prev.custom_path {
                table.by_custom_path.remove(&old_custom);
            }
        }
        if let Some(custom) = &normalized_custom {
            if let Some(owner_exec) = table.by_custom_path.get(custom) {
                if owner_exec != execution_id.as_str() {
                    return Err(format!(
                        "custom webhook path {custom:?} is already claimed by execution {owner_exec}"
                    ));
                }
            }
            table
                .by_custom_path
                .insert(custom.clone(), execution_id.as_str().to_owned());
        }

        let mut mounted = vec![
            format!("/webhooks/{}", execution_id.as_str()),
            format!("/client/webhooks/{}", execution_id.as_str()),
        ];
        if let Some(custom) = &normalized_custom {
            if !mounted.contains(custom) {
                mounted.push(custom.clone());
            }
        }

        table.by_execution.insert(
            execution_id.as_str().to_owned(),
            RegisteredWebhookRoute {
                execution_id: execution_id.clone(),
                owner_agent_id: owner_agent_id.to_owned(),
                custom_path: normalized_custom,
                secret_ref: trimmed_secret.to_owned(),
                tx,
            },
        );
        Ok(mounted)
    }

    fn unregister_webhook(&self, execution_id: &ExecutionId) {
        let mut table = self.table.write().unwrap_or_else(|e| e.into_inner());
        if let Some(removed) = table.by_execution.remove(execution_id.as_str()) {
            if let Some(custom) = removed.custom_path {
                table.by_custom_path.remove(&custom);
            }
        }
    }
}

impl advance_client_api::WebhookDispatchPort for WebhookRouter {
    fn handle_webhook<'a>(
        &'a self,
        execution_id: &'a str,
        signature_header: Option<&'a str>,
        body: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = u16> + Send + 'a>> {
        Box::pin(async move { self.handle_post(execution_id, signature_header, body).await })
    }
}

#[cfg(test)]
mod webhook_router_tests {
    use super::*;
    use cap_secrets::InMemorySecretStorage;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    fn sign_hex(secret: &str, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    }

    #[tokio::test]
    async fn multiplexed_webhook_router_verifies_cap_secrets_hmac_and_dispatches() {
        let secret_store = Arc::new(SecretStore::new(
            Zeroizing::new([7u8; 32]),
            Arc::new(InMemorySecretStorage::new()),
        ));
        let secret_val = "0123456789abcdef0123456789abcdef";
        secret_store
            .store("github_hook_secret", secret_val)
            .unwrap();

        let router = Arc::new(WebhookRouter::new().with_secret_store(Some(secret_store)));
        let (tx, mut rx) = mpsc::channel(4);
        let exec_id = ExecutionId::new("gh-pr-hook");
        let mounted = router
            .register_webhook(&exec_id, "agent-root", None, "github_hook_secret", tx)
            .unwrap();
        assert!(mounted.contains(&"/webhooks/gh-pr-hook".to_string()));
        assert!(mounted.contains(&"/client/webhooks/gh-pr-hook".to_string()));

        // Unknown execution -> 404
        assert_eq!(router.handle_post("unknown-exec", None, b"{}").await, 404);

        // Missing signature -> 401
        assert_eq!(
            router
                .handle_post("gh-pr-hook", None, b"{\"action\":\"opened\"}")
                .await,
            401
        );

        // Wrong signature -> 401
        assert_eq!(
            router
                .handle_post(
                    "gh-pr-hook",
                    Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
                    b"{\"action\":\"opened\"}",
                )
                .await,
            401
        );

        // Valid HMAC signature -> 200 & TriggerFireEvent delivered
        let body = b"{\"action\":\"opened\"}";
        let sig = sign_hex(secret_val, body);
        assert_eq!(
            router.handle_post("gh-pr-hook", Some(&sig), body).await,
            200
        );
        let fired = rx.recv().await.expect("webhook event");
        assert_eq!(fired.trigger_type, "webhook");
        assert_eq!(fired.trigger_context.unwrap().payload, body);

        // Unregister -> 404
        router.unregister_webhook(&exec_id);
        assert_eq!(
            router.handle_post("gh-pr-hook", Some(&sig), body).await,
            404
        );
    }
}
