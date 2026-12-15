//! Public HTTP/WebSocket transport for CONTRACT-190/191 and the embedded Web Console.
//!
//! This module deliberately owns no provider adapters.  HTTP calls and every WebSocket poll are
//! converted to [`ClientRequest`] and pass through [`ClientApi::handle`], preserving the canonical
//! admission → version → body → origin → auth → CSRF/idempotency → provider gate order.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::connect_info::ConnectInfo;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ORIGIN,
    SEC_WEBSOCKET_PROTOCOL, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Map, Value};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::cursor::ClientCursorCodec;
use crate::deltas::{
    resolve_stream_request, DeltaPumpExit, DeltaSubscriberPermit, LlmDeltaHub,
    LlmDeltaStreamRequest, LlmDeltaWirePage, ReauthDeadline,
};
use crate::envelope::{ClientEnvelope, ClientError, ClientErrorCode, API_VERSION};
use crate::events::{ClientEventPage, ClientEventStreamRequest};
use crate::families::{PollEmit, PollStreamEntry};
use crate::listener_proof::ListenerKey;
use crate::request::{ClientRequest, Method};
use crate::routes;
use crate::{ClientApi, SessionAdmission};

const INDEX_HTML: &str = include_str!("../../../clients/web-console/index.html");
const APP_JS: &str = include_str!("../../../clients/web-console/app.js");
const STYLES_CSS: &str = include_str!("../../../clients/web-console/styles.css");

const VERSION_HEADER: &str = "x-advance-api-version";
const CSRF_HEADER: &str = "x-csrf-token";
const IDEMPOTENCY_HEADER: &str = "idempotency-key";
const BEARER_PROTOCOL_PREFIX: &str = "advance.bearer.";
const POLL_INTERVAL_MS: u64 = 250;
const HEARTBEAT_INTERVAL_SECS: u64 = 15;
/// FIX 3: cap the delta pump's beat-arm inbound drain per wake. The drain always yields back to
/// the `select!` after this many frames, so an inbound flood cannot starve the cut / deadline
/// arms and the per-frame error-envelope write is bounded per wake.
const DELTA_INBOUND_DRAIN_PER_BEAT: usize = 32;
/// How long an events WebSocket task waits to hand its `Close` frame to a peer that stopped
/// reading, once [`ClientApiServer::shutdown_ingress`] cancels it.
const WS_CLOSE_GRACE: Duration = Duration::from_secs(1);

/// Browser-visible WebSocket protocol.  The bearer token is sent as a second, unselected
/// `advance.bearer.<hex>` protocol so it does not enter the URL, browser history, or proxy logs.
pub const CLIENT_WS_PROTOCOL: &str = "advance.client.2026-09-17";

/// The request header of the foreground re-verification challenge (ADR 2026-10-03 D3): a fresh
/// 32-byte random nonce in hex. A listener whose API admits only in-process sessions
/// ([`SessionAdmission::InProcessOnly`]) answers it on `GET /client/health` itself, before any
/// dispatch: `204 No Content` carrying [`LISTENER_PROOF_HEADER`]. Every other listener ignores it.
pub const LISTENER_CHALLENGE_HEADER: &str = "x-advance-listener-challenge";

/// The response header carrying a listener's answer to [`LISTENER_CHALLENGE_HEADER`]: the hex
/// HMAC-SHA256 of the nonce under the listener's in-process key, which
/// [`ClientApiServer::answers_challenge`] checks.
pub const LISTENER_PROOF_HEADER: &str = "x-advance-listener-proof";

#[derive(Clone)]
pub(crate) struct TransportState {
    pub(crate) api: Arc<ClientApi>,
    max_body_bytes: usize,
    /// Bounds concurrent blocking-pool dispatches (HTTP requests + WS seeds) so a caller cannot
    /// pin the pool / grow an unbounded queue; excess fails closed with `module_unavailable`.
    dispatch: Arc<Semaphore>,
    /// The upgraded WebSocket tasks of this router (axum spawns them detached).
    ws: WsTracking,
    /// The listener's re-verification key: only a router a [`ClientApiServer`] serves under
    /// [`SessionAdmission::InProcessOnly`] has one (and answers [`LISTENER_CHALLENGE_HEADER`]).
    listener_key: Option<Arc<ListenerKey>>,
    /// Listener bind address when known (Host allowlist for the raw route).
    pub(crate) local_addr: Option<SocketAddr>,
}

/// Cancellation and tracking of a router's upgraded WebSocket tasks: every `on_upgrade` task
/// holds a tracker token and ends when `cancel` fires, so [`ClientApiServer::shutdown_ingress`]
/// can close them and wait until none is left.
#[derive(Clone)]
struct WsTracking {
    cancel: CancellationToken,
    tasks: TaskTracker,
}

impl WsTracking {
    fn new() -> Self {
        Self {
            cancel: CancellationToken::new(),
            tasks: TaskTracker::new(),
        }
    }
}

/// The dispatch permit count for `api`. Clamped to a sane window: the lower bound guards a zero
/// cap (would wedge the server); the upper clamp guards a misconfigured huge value (above tokio's
/// `Semaphore::MAX_PERMITS` would panic).
fn dispatch_permits(api: &ClientApi) -> u32 {
    let permits = api.config().max_concurrent_dispatch.clamp(1, 65_536);
    u32::try_from(permits).unwrap_or(65_536)
}

/// Build the public router.  It contains embedded console assets (not under
/// `SessionAdmission::InProcessOnly`) and `/client/*` routes.
/// ConnectInfo is required so the core can enforce loopback admission from the real peer address.
pub fn client_api_router(api: Arc<ClientApi>) -> Router {
    let dispatch = Arc::new(Semaphore::new(dispatch_permits(&api) as usize));
    router_with(api, WsTracking::new(), dispatch, None, None)
}

fn router_with(
    api: Arc<ClientApi>,
    ws: WsTracking,
    dispatch: Arc<Semaphore>,
    listener_key: Option<Arc<ListenerKey>>,
    local_addr: Option<SocketAddr>,
) -> Router {
    let console = api.config().serves_web_console();
    let max_body_bytes = api.config().max_body_bytes;
    let state = TransportState {
        api,
        max_body_bytes,
        dispatch,
        ws,
        listener_key,
        local_addr,
    };
    let mut router = Router::new();
    if console {
        router = router
            .route("/", get(index))
            .route("/index.html", get(index))
            .route("/app.js", get(app_js))
            .route("/styles.css", get(styles_css));
    }
    router
        .route(routes::PATH_EVENTS_STREAM, get(event_stream_transport))
        .route(routes::PATH_LLM_DELTAS_STREAM, get(delta_stream_transport))
        .route(
            routes::TPL_FILES_RAW,
            get(crate::files_raw::raw_get)
                .head(crate::files_raw::raw_head)
                .put(crate::files_raw::raw_put),
        )
        .route("/webhooks/{execution_id}", post(webhook_transport))
        .route("/client/webhooks/{execution_id}", post(webhook_transport))
        .route(
            "/client/{*path}",
            get(http_client_request)
                .post(http_client_request)
                .patch(http_client_request)
                .delete(http_client_request),
        )
        .with_state(state)
}

/// A bound public Client API server with deterministic graceful shutdown.
pub struct ClientApiServer {
    local_addr: SocketAddr,
    api: Arc<ClientApi>,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<io::Result<()>>,
    ws: WsTracking,
    dispatch: Arc<Semaphore>,
    permits: u32,
    /// Drawn at bind time under [`SessionAdmission::InProcessOnly`] only; it never leaves this
    /// listener and its router.
    listener_key: Option<Arc<ListenerKey>>,
}

/// A fresh re-verification key for a listener serving `api`: only under
/// [`SessionAdmission::InProcessOnly`]; every other admission keeps its router unchanged.
fn listener_key_for(api: &ClientApi) -> Option<Arc<ListenerKey>> {
    (api.config().session_admission == SessionAdmission::InProcessOnly)
        .then(|| Arc::new(ListenerKey::generate()))
}

/// What [`ClientApiServer::shutdown_ingress`] observed. The `Arc<ClientApi>` is always handed
/// back, whatever happened to the listener, so its owner can still clear the provider slots.
pub struct ShutdownIngress {
    pub api: Arc<ClientApi>,
    /// The serve task's own result; `Ok(())` when it overran the budget and was aborted.
    pub serve: io::Result<()>,
    /// Every upgraded WebSocket task ended within the budget.
    pub ws_joined: bool,
    /// Every in-flight dispatch (an HTTP request's or a WebSocket poll's `handle()` on the
    /// blocking pool) returned its permit within the budget.
    pub drained: bool,
    /// The serve task (it waits for every open HTTP connection) did not finish within the budget
    /// and was aborted.
    pub serve_overran: bool,
}

/// What [`ClientApiServer::retire`] observed. The `Arc<ClientApi>` is handed back for the next
/// listener.
pub struct RetiredClientApiServer {
    pub api: Arc<ClientApi>,
    pub local_addr: SocketAddr,
    /// The serve task's own result; `Ok(())` when it overran the budget and was aborted.
    pub serve: io::Result<()>,
    /// Every upgraded WebSocket task of this listener ended within the budget.
    pub ws_joined: bool,
    /// Every dispatch this listener admitted returned its permit within the budget.
    pub drained: bool,
    /// The serve task did not finish within the budget and was aborted.
    pub serve_overran: bool,
}

impl ClientApiServer {
    /// Bind the configured IP and caller-selected port.  A non-loopback bind is rejected before
    /// touching the socket unless `remote_bind_enabled` is explicitly true.
    pub async fn bind(api: Arc<ClientApi>, port: u16) -> io::Result<Self> {
        let ip = api.config().bind_addr;
        if !ip.is_loopback() && !api.config().remote_bind_enabled {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "client API non-loopback bind is disabled",
            ));
        }
        let listener = TcpListener::bind(SocketAddr::new(ip, port)).await?;
        let local_addr = listener.local_addr()?;
        Self::serve(listener, local_addr, api)
    }

    /// Bind an OS-selected loopback socket first, then construct the API with
    /// knowledge of its exact same-origin URL. This keeps the default empty
    /// browser allowlist fail-closed while letting the production composition
    /// install only the actual local console origin (including its port).
    pub async fn bind_local_factory<F>(port: u16, factory: F) -> io::Result<Self>
    where
        F: FnOnce(SocketAddr) -> Arc<ClientApi>,
    {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?;
        let local_addr = listener.local_addr()?;
        let api = factory(local_addr);
        if api.config().bind_addr != local_addr.ip()
            || (!api.config().bind_addr.is_loopback() && !api.config().remote_bind_enabled)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local console API configuration does not match its loopback listener",
            ));
        }
        Self::serve(listener, local_addr, api)
    }

    fn serve(
        listener: TcpListener,
        local_addr: SocketAddr,
        api: Arc<ClientApi>,
    ) -> io::Result<Self> {
        let permits = dispatch_permits(&api);
        let dispatch = Arc::new(Semaphore::new(permits as usize));
        let ws = WsTracking::new();
        let listener_key = listener_key_for(&api);
        let router = router_with(
            Arc::clone(&api),
            ws.clone(),
            Arc::clone(&dispatch),
            listener_key.clone(),
            Some(local_addr),
        );
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            use axum::serve::ListenerExt;
            let listener = listener.tap_io(set_accepted_nodelay);
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .map_err(io::Error::other)
        });
        Ok(Self {
            local_addr,
            api,
            shutdown: Some(shutdown_tx),
            task,
            ws,
            dispatch,
            permits,
            listener_key,
        })
    }

    /// A listener as its owner still holds it after the OS reclaimed its socket (a suspended
    /// mobile app): the serve task keeps running until shutdown, but nothing of this listener
    /// accepts anywhere, and [`local_addr`](Self::local_addr) names `claimed`, which any other
    /// socket may now bind.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn reclaimed_for_test(api: Arc<ClientApi>, claimed: SocketAddr) -> Self {
        let permits = dispatch_permits(&api);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = shutdown_rx.await;
            Ok(())
        });
        Self {
            local_addr: claimed,
            listener_key: listener_key_for(&api),
            api,
            shutdown: Some(shutdown_tx),
            task,
            ws: WsTracking::new(),
            dispatch: Arc::new(Semaphore::new(permits as usize)),
            permits,
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn api(&self) -> Arc<ClientApi> {
        Arc::clone(&self.api)
    }

    /// Whether this listener's serve task is still running. Necessary but not sufficient for
    /// the socket to be this listener's: the serve task keeps retrying after its socket fails
    /// (an OS that reclaimed it, for one), so only [`answers_challenge`](Self::answers_challenge)
    /// tells whether [`local_addr`](Self::local_addr) is still this listener.
    pub fn is_serving(&self) -> bool {
        !self.task.is_finished()
    }

    /// ADR 2026-10-03 D3 foreground re-verification: whether the socket at
    /// [`local_addr`](Self::local_addr) is still this listener. It is when the serve task runs and
    /// that socket answers a fresh random challenge ([`LISTENER_CHALLENGE_HEADER`] on
    /// `GET /client/health`, with no session, cookie or other credential) with the HMAC of the
    /// challenge under this listener's key, drawn at bind time, which never leaves the process.
    /// Any other responder on that port (another app that bound it after the OS reclaimed this
    /// listener's socket) cannot answer, however it speaks HTTP. Bounded by `budget`.
    ///
    /// Only a listener whose API admits [`SessionAdmission::InProcessOnly`] answers the
    /// challenge; under any other admission this is `false` without connecting.
    pub async fn answers_challenge(&self, budget: Duration) -> bool {
        let Some(key) = self.listener_key.as_deref() else {
            return false;
        };
        if !self.is_serving() {
            return false;
        }
        crate::listener_proof::verify(self.local_addr, key, budget).await
    }

    pub async fn shutdown(mut self) -> io::Result<()> {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self.task
            .await
            .map_err(|error| io::Error::other(format!("client API task join: {error}")))?
    }

    /// Stop all ingress within `budget` (one deadline shared by every wait) and hand the API back.
    ///
    /// 1. The listener stops accepting (graceful signal) and every upgraded WebSocket task is
    ///    cancelled: each sends `Close` (bounded) and ends.
    /// 2. The serve task is awaited; it waits for every open HTTP connection. Past the deadline it
    ///    is aborted (`serve_overran`).
    /// 3. The WebSocket tasks are awaited (`ws_joined`).
    /// 4. The dispatch permits are drained (OSS pool, then each extension pool), i.e. every
    ///    `handle()` still running on the blocking pool has returned (`drained`); then each
    ///    semaphore is closed, so any straggling request fails closed with `module_unavailable`.
    ///
    /// Never fails: every abnormal outcome is reported in [`ShutdownIngress`].
    pub async fn shutdown_ingress(mut self, budget: Duration) -> ShutdownIngress {
        let deadline = tokio::time::Instant::now() + budget;
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self.ws.cancel.cancel();
        let (serve, serve_overran) = match tokio::time::timeout_at(deadline, &mut self.task).await {
            Ok(Ok(result)) => (result, false),
            Ok(Err(join)) => (
                Err(io::Error::other(format!("client API task join: {join}"))),
                false,
            ),
            Err(_) => {
                self.task.abort();
                let _ = (&mut self.task).await;
                (Ok(()), true)
            }
        };
        self.ws.tasks.close();
        let ws_joined = tokio::time::timeout_at(deadline, self.ws.tasks.wait())
            .await
            .is_ok();
        let drain = tokio::time::timeout_at(
            deadline,
            Arc::clone(&self.dispatch).acquire_many_owned(self.permits),
        )
        .await;
        let mut drained = matches!(drain, Ok(Ok(_)));
        drained &= drain_extension_pools(&self.api, deadline).await;
        // Closed while the drained permits are still held, so no dispatch can slip in between.
        self.dispatch.close();
        drop(drain);
        ShutdownIngress {
            api: self.api,
            serve,
            ws_joined,
            drained,
            serve_overran,
        }
    }

    /// Stop this listener — not the API — within `budget`, so the same `ClientApi` can be served by a
    /// new listener: the socket stops accepting, this listener's WebSocket tasks are cancelled and
    /// awaited, the serve task is awaited (aborted past the deadline, which drops the socket), and this
    /// listener's dispatch permits are drained and its semaphore closed. Unlike
    /// [`shutdown_ingress`](Self::shutdown_ingress) it does not drain or close the extension dispatch
    /// pools the `ClientApi` holds (the next listener shares them).
    pub async fn retire(mut self, budget: Duration) -> RetiredClientApiServer {
        let local_addr = self.local_addr;
        let deadline = tokio::time::Instant::now() + budget;
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self.ws.cancel.cancel();
        let (serve, serve_overran) = match tokio::time::timeout_at(deadline, &mut self.task).await {
            Ok(Ok(result)) => (result, false),
            Ok(Err(join)) => (
                Err(io::Error::other(format!("client API task join: {join}"))),
                false,
            ),
            Err(_) => {
                self.task.abort();
                let _ = (&mut self.task).await;
                (Ok(()), true)
            }
        };
        self.ws.tasks.close();
        let ws_joined = tokio::time::timeout_at(deadline, self.ws.tasks.wait())
            .await
            .is_ok();
        let drain = tokio::time::timeout_at(
            deadline,
            Arc::clone(&self.dispatch).acquire_many_owned(self.permits),
        )
        .await;
        let drained = matches!(drain, Ok(Ok(_)));
        // Closed while the drained permits are still held, so no dispatch can slip in between.
        self.dispatch.close();
        drop(drain);
        RetiredClientApiServer {
            api: self.api,
            local_addr,
            serve,
            ws_joined,
            drained,
            serve_overran,
        }
    }

    /// The ingress shutdown of an API that has no listener any more (its last listener was retired
    /// and none could be bound again): drains and closes the extension dispatch pools within `budget`
    /// exactly as `shutdown_ingress` does, and hands the API back.
    /// `serve: Ok(())`, `ws_joined: true`, `serve_overran: false`, `drained`: the pools drained.
    pub async fn shutdown_unbound(api: Arc<ClientApi>, budget: Duration) -> ShutdownIngress {
        let deadline = tokio::time::Instant::now() + budget;
        let drained = drain_extension_pools(&api, deadline).await;
        ShutdownIngress {
            api,
            serve: Ok(()),
            ws_joined: true,
            drained,
            serve_overran: false,
        }
    }
}

/// Drain and close every extension dispatch pool. `true` when every pool returned its permits
/// within `deadline`. Closed while any drained permits are still held, so no dispatch can slip
/// in between.
async fn drain_extension_pools(api: &ClientApi, deadline: tokio::time::Instant) -> bool {
    let mut drained = true;
    for (sem, n) in api.extension_dispatch_pools() {
        let ext_drain =
            tokio::time::timeout_at(deadline, Arc::clone(&sem).acquire_many_owned(n)).await;
        drained &= matches!(ext_drain, Ok(Ok(_)));
        sem.close();
        drop(ext_drain);
    }
    drained
}

async fn index() -> Response {
    static_asset(Html(INDEX_HTML), "text/html; charset=utf-8", false)
}

async fn app_js() -> Response {
    static_asset(APP_JS, "text/javascript; charset=utf-8", true)
}

async fn styles_css() -> Response {
    static_asset(STYLES_CSS, "text/css; charset=utf-8", true)
}

fn static_asset(body: impl IntoResponse, content_type: &'static str, immutable: bool) -> Response {
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        content_type.parse().expect("static content type"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(
        CONTENT_SECURITY_POLICY,
        "default-src 'self'; connect-src 'self' ws: wss:; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
            .parse()
            .unwrap(),
    );
    headers.insert(
        CACHE_CONTROL,
        if immutable {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        }
        .parse()
        .unwrap(),
    );
    response
}

async fn http_client_request(
    State(state): State<TransportState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(path): Path<String>,
    request: Request<Body>,
) -> Response {
    let path = format!("/client/{path}");
    if let Some(key) = state.listener_key.as_deref() {
        if let Some(answer) = listener_challenge_answer(key, &path, &request) {
            return answer;
        }
    }
    // A poll stream is a GET upgrade. Any other request to its path is plain HTTP: a POST that
    // carries the upgrade headers never runs the stream's read.
    if request.method() == axum::http::Method::GET && is_websocket_upgrade(request.headers()) {
        if let Some(entry) = state.api.poll_stream_for(&path) {
            return poll_stream_transport(state, peer, path, entry, request).await;
        }
    }
    handle_http(state, peer.ip(), path, request).await
}

/// The transport's own answer to a listener challenge (see [`LISTENER_CHALLENGE_HEADER`]): a
/// `GET /client/health` without an `Origin` that carries a well-formed challenge gets
/// `204 No Content` with the proof, before any dispatch. Any other request is not one (`None`)
/// and goes through the gate chain as usual.
fn listener_challenge_answer(
    key: &ListenerKey,
    path: &str,
    request: &Request<Body>,
) -> Option<Response> {
    if request.method() != axum::http::Method::GET
        || path != routes::PATH_HEALTH
        || request.headers().contains_key(ORIGIN)
    {
        return None;
    }
    let challenge = header_string(request.headers(), LISTENER_CHALLENGE_HEADER)?;
    let proof = HeaderValue::from_str(&key.answer(&challenge)?).ok()?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers = response.headers_mut();
    headers.insert(LISTENER_PROOF_HEADER, proof);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Some(response)
}

/// Incident (grok-housekeeping clippy stage 1): blessed client-api
/// transport site. `handle()` is sync; provider adapters may
/// `Runtime::block_on` internally, so this runs `handle()` on
/// `spawn_blocking` rather than `Handle::block_on` on the async
/// worker (nested-runtime panic). Root `clippy.toml` bans
/// `Handle::block_on` and `futures::executor::block_on`.
#[allow(
    clippy::disallowed_methods,
    reason = "blessed transport: spawn_blocking around sync handle(); never Handle::block_on on the async worker"
)]
async fn event_stream_transport(
    State(state): State<TransportState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<Body>,
) -> Response {
    if !is_websocket_upgrade(request.headers()) {
        return handle_http(state, peer.ip(), "/client/events/stream".into(), request).await;
    }

    let (mut parts, _body) = request.into_parts();
    let headers = parts.headers.clone();
    let token = websocket_bearer(&headers);
    let origin = header_string(&headers, ORIGIN.as_str());
    let api_version = websocket_version(&headers);
    let seed_request = ClientRequest {
        api_version,
        method: Method::Get,
        path: "/client/events/stream".into(),
        session_token: token.clone(),
        origin: origin.clone(),
        csrf_token: None,
        idempotency_key: None,
        is_loopback_peer: peer.ip().is_loopback(),
        body: serde_json::json!({ "limit": 0 }),
    };
    // `handle()` is sync and its provider adapters may bridge async host surfaces via `block_on`,
    // which panics on a tokio async worker. Run it on a blocking-pool thread (as the poll loop at
    // `websocket_loop` does); a join error (a panic escaping `handle()`) maps to a stable 503.
    // A dispatch permit bounds concurrent blocking-pool submissions (fail closed if saturated).
    let seed = match state.dispatch.clone().try_acquire_owned() {
        Ok(permit) => {
            let seed_api = Arc::clone(&state.api);
            // The permit is moved INTO the blocking closure so it is held for the real `handle()`
            // duration and released when the closure returns — NOT tied to this (cancellable) future.
            // If the client disconnects, the future is dropped but the detached `spawn_blocking`
            // closure keeps running AND keeps the permit, so the cap tracks real pool occupancy.
            match tokio::task::spawn_blocking(move || {
                let _permit = permit;
                seed_api.handle(seed_request)
            })
            .await
            {
                Ok(envelope) => envelope,
                Err(_) => transport_error(
                    ClientErrorCode::ModuleUnavailable,
                    "event stream unavailable",
                ),
            }
        }
        Err(_) => transport_error(
            ClientErrorCode::ModuleUnavailable,
            "server at dispatch capacity",
        ),
    };
    if seed.is_err() {
        return envelope_response(seed);
    }

    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };
    let api = Arc::clone(&state.api);
    let dispatch = state.dispatch.clone();
    // Taken BEFORE `on_upgrade`, so the window between axum's spawn and the callback is tracked.
    let tracked = state.ws.tasks.token();
    let cancel = state.ws.cancel.clone();
    ws.protocols([CLIENT_WS_PROTOCOL])
        .on_upgrade(move |socket| async move {
            let _tracked = tracked;
            websocket_loop(
                socket,
                api,
                dispatch,
                peer.ip(),
                token,
                origin,
                seed,
                cancel,
            )
            .await
        })
}

/// Incident (grok-housekeeping clippy stage 1): blessed client-api
/// poll-stream transport site. Same spawn_blocking rule as
/// [`event_stream_transport`] — never `Handle::block_on` on this
/// async worker.
#[allow(
    clippy::disallowed_methods,
    reason = "blessed transport: spawn_blocking around sync handle(); never Handle::block_on on the async worker"
)]
async fn poll_stream_transport(
    state: TransportState,
    peer: SocketAddr,
    path: String,
    entry: Arc<PollStreamEntry>,
    request: Request<Body>,
) -> Response {
    let (mut parts, _body) = request.into_parts();
    let headers = parts.headers.clone();
    let token = websocket_bearer(&headers);
    let origin = header_string(&headers, ORIGIN.as_str());
    let api_version = websocket_version(&headers);
    let seed_request = ClientRequest {
        api_version,
        method: Method::Get,
        path: path.clone(),
        session_token: token.clone(),
        origin: origin.clone(),
        csrf_token: None,
        idempotency_key: None,
        is_loopback_peer: peer.ip().is_loopback(),
        body: Value::Null,
    };
    let seed = match entry.dispatch.clone().try_acquire_owned() {
        Ok(permit) => {
            let seed_api = Arc::clone(&state.api);
            match tokio::task::spawn_blocking(move || {
                let _permit = permit;
                seed_api.handle(seed_request)
            })
            .await
            {
                Ok(envelope) => envelope,
                Err(_) => transport_error(
                    ClientErrorCode::ModuleUnavailable,
                    "poll stream unavailable",
                ),
            }
        }
        Err(_) => transport_error(
            ClientErrorCode::ModuleUnavailable,
            "server at dispatch capacity",
        ),
    };
    if seed.is_err() {
        return envelope_response(seed);
    }

    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };
    let api = Arc::clone(&state.api);
    let max_body_bytes = state.max_body_bytes;
    let tracked = state.ws.tasks.token();
    let cancel = state.ws.cancel.clone();
    ws.protocols([CLIENT_WS_PROTOCOL])
        .on_upgrade(move |socket| async move {
            let _tracked = tracked;
            poll_stream_socket(
                socket,
                api,
                entry,
                path,
                peer.ip(),
                token,
                origin,
                seed,
                max_body_bytes,
                cancel,
            )
            .await
        })
}

/// The poll-stream WebSocket task. Shutdown preempts the loop wherever it waits (a send to a
/// peer that stopped reading included); the courtesy `Close` is then bounded.
#[allow(clippy::too_many_arguments)]
async fn poll_stream_socket(
    mut socket: WebSocket,
    api: Arc<ClientApi>,
    entry: Arc<PollStreamEntry>,
    path: String,
    peer_ip: IpAddr,
    token: Option<String>,
    origin: Option<String>,
    seed: ClientEnvelope<Value>,
    max_body_bytes: usize,
    cancel: CancellationToken,
) {
    let cancelled = tokio::select! {
        biased;
        () = cancel.cancelled() => true,
        () = poll_stream_loop(
            &mut socket,
            api,
            entry,
            path,
            peer_ip,
            token,
            origin,
            seed,
            max_body_bytes,
        ) => false,
    };
    if cancelled {
        let _ = tokio::time::timeout(WS_CLOSE_GRACE, socket.send(Message::Close(None))).await;
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::disallowed_methods,
    reason = "blessed transport: spawn_blocking around sync handle(); never Handle::block_on on the async worker"
)]
async fn poll_stream_loop(
    socket: &mut WebSocket,
    api: Arc<ClientApi>,
    entry: Arc<PollStreamEntry>,
    path: String,
    peer_ip: IpAddr,
    token: Option<String>,
    origin: Option<String>,
    seed: ClientEnvelope<Value>,
    max_body_bytes: usize,
) {
    let mut cursor = seed
        .data
        .as_ref()
        .and_then(|data| data.pointer(entry.cursor).cloned());
    if send_envelope(socket, &seed).await.is_err() {
        return;
    }
    let mut poll = tokio::time::interval(Duration::from_millis(POLL_INTERVAL_MS));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut heartbeat = tokio::time::interval(Duration::from_secs(HEARTBEAT_INTERVAL_SECS));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    poll.tick().await;
    heartbeat.tick().await;
    let mut base = Value::Null;

    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if text.len() > max_body_bytes {
                            let envelope = transport_error(
                                ClientErrorCode::RequestTooLarge,
                                "body exceeds max",
                            );
                            let _ = send_envelope(socket, &envelope).await;
                            break;
                        }
                        match serde_json::from_str::<Value>(text.as_str()) {
                            Ok(Value::Object(map)) => base = Value::Object(map),
                            _ => {
                                let envelope = transport_error(
                                    ClientErrorCode::InvalidState,
                                    "invalid JSON request body",
                                );
                                let _ = send_envelope(socket, &envelope).await;
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(bytes))) => {
                        if socket.send(Message::Pong(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                }
            }
            _ = poll.tick() => {
                let permit = match entry.dispatch.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => continue,
                };
                let mut body = base.clone();
                if let Some(cursor) = cursor.as_ref() {
                    write_json_pointer(&mut body, entry.cursor, cursor.clone());
                }
                let request = ClientRequest {
                    api_version: API_VERSION.to_string(),
                    method: Method::Get,
                    path: path.clone(),
                    session_token: token.clone(),
                    origin: origin.clone(),
                    csrf_token: None,
                    idempotency_key: None,
                    is_loopback_peer: peer_ip.is_loopback(),
                    body,
                };
                let worker_api = Arc::clone(&api);
                let envelope = match tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    worker_api.handle(request)
                })
                .await
                {
                    Ok(envelope) => envelope,
                    Err(_) => transport_error(
                        ClientErrorCode::ModuleUnavailable,
                        "poll stream unavailable",
                    ),
                };
                if let Some(data) = envelope.data.as_ref() {
                    if let Some(next) = data.pointer(entry.cursor) {
                        cursor = Some(next.clone());
                    }
                    if poll_emit_holds(data, entry.emit)
                        && send_envelope(socket, &envelope).await.is_err()
                    {
                        break;
                    }
                } else {
                    let _ = send_envelope(socket, &envelope).await;
                    break;
                }
            }
            _ = heartbeat.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }
}

fn poll_emit_holds(data: &Value, emit: PollEmit) -> bool {
    match emit {
        PollEmit::NonEmptyArrayAt(pointer) => data
            .pointer(pointer)
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty()),
    }
}

fn write_json_pointer(doc: &mut Value, pointer: &str, value: Value) {
    let mut tokens = pointer[1..]
        .split('/')
        .map(|token| token.replace("~1", "/").replace("~0", "~"));
    let Some(first) = tokens.next() else {
        *doc = value;
        return;
    };
    if !doc.is_object() {
        *doc = Value::Object(Map::new());
    }
    let mut current = doc;
    let mut token = first;
    loop {
        match tokens.next() {
            None => {
                if let Value::Object(map) = current {
                    map.insert(token, value);
                }
                return;
            }
            Some(next) => {
                let Value::Object(map) = current else {
                    return;
                };
                let entry = map
                    .entry(token)
                    .or_insert_with(|| Value::Object(Map::new()));
                if !entry.is_object() {
                    *entry = Value::Object(Map::new());
                }
                current = entry;
                token = next;
            }
        }
    }
}

/// Incident (grok-housekeeping clippy stage 1): blessed client-api
/// HTTP transport site. Same spawn_blocking rule as
/// [`event_stream_transport`] — never `Handle::block_on` on this
/// async worker.
async fn webhook_transport(
    State(state): State<TransportState>,
    Path(execution_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> StatusCode {
    const MAX_WEBHOOK_BYTES: usize = 1024 * 1024;
    let Some(port) = state.api.webhook_dispatch() else {
        return StatusCode::NOT_FOUND;
    };
    let bytes = match to_bytes(body, MAX_WEBHOOK_BYTES + 1).await {
        Ok(b) if b.len() <= MAX_WEBHOOK_BYTES => b,
        _ => return StatusCode::PAYLOAD_TOO_LARGE,
    };
    let sig = headers
        .get("x-signature")
        .or_else(|| headers.get("x-hub-signature-256"))
        .and_then(|v| v.to_str().ok());
    let code = port.handle_webhook(&execution_id, sig, &bytes).await;
    StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn is_execution_item_path(path: &str) -> bool {
    match path.strip_prefix("/client/executions/") {
        Some(rest) => !rest.is_empty() && !rest.contains('/') && !rest.contains(':'),
        None => false,
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "blessed transport: spawn_blocking around sync handle(); never Handle::block_on on the async worker"
)]
async fn handle_http(
    state: TransportState,
    peer_ip: IpAddr,
    path: String,
    request: Request<Body>,
) -> Response {
    let (parts, body) = request.into_parts();
    let (method, path) = match parts.method.as_str() {
        "GET" => (Method::Get, path),
        "POST" => (Method::Post, path),
        "PATCH" if is_execution_item_path(&path) => (Method::Post, format!("{path}:update")),
        "DELETE" if is_execution_item_path(&path) => (Method::Post, format!("{path}:delete")),
        _ => {
            return envelope_response(transport_error(
                ClientErrorCode::UnknownRoute,
                "unsupported method",
            ))
        }
    };
    let body = if method == Method::Get {
        query_body(parts.uri.query())
    } else {
        match to_bytes(body, state.max_body_bytes).await {
            Ok(bytes) if bytes.is_empty() => Value::Null,
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(value) => value,
                Err(_) => {
                    return envelope_response(transport_error(
                        ClientErrorCode::InvalidState,
                        "invalid JSON request body",
                    ))
                }
            },
            Err(_) => {
                return envelope_response(transport_error(
                    ClientErrorCode::RequestTooLarge,
                    "body exceeds max",
                ))
            }
        }
    };
    let pool = state
        .api
        .extension_dispatch_for(&path)
        .unwrap_or_else(|| state.dispatch.clone());
    let req = ClientRequest {
        api_version: header_string(&parts.headers, VERSION_HEADER)
            .unwrap_or_else(|| API_VERSION.to_string()),
        method,
        path,
        session_token: bearer(&parts.headers),
        origin: header_string(&parts.headers, ORIGIN.as_str()),
        csrf_token: header_string(&parts.headers, CSRF_HEADER),
        idempotency_key: header_string(&parts.headers, IDEMPOTENCY_HEADER),
        is_loopback_peer: peer_ip.is_loopback(),
        body,
    };
    // Run the sync core on a blocking-pool thread (see the WS-seed note above): a `block_on`-bridging
    // provider would nested-runtime-panic if `handle()` ran directly on this async worker. A join
    // error (a panic escaping `handle()`, e.g. from an out-of-`run_handler` site) maps to a stable 503.
    // A dispatch permit bounds concurrent blocking-pool submissions so a caller cannot pin the pool /
    // grow an unbounded queue on the uncapped provider families; excess fails closed with 503.
    // An extension request takes only its own permit, never the shared OSS pool.
    let permit = match pool.try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return envelope_response(transport_error(
                ClientErrorCode::ModuleUnavailable,
                "server at dispatch capacity",
            ))
        }
    };
    let api = Arc::clone(&state.api);
    // Move the permit INTO the blocking closure so it tracks real pool occupancy: `spawn_blocking`
    // closures are not cancellable, so if this future is dropped on client disconnect the detached
    // closure keeps running AND keeps the permit until `handle()` returns.
    let envelope = match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        api.handle(req)
    })
    .await
    {
        Ok(envelope) => envelope,
        Err(_) => transport_error(
            ClientErrorCode::ModuleUnavailable,
            "client request unavailable",
        ),
    };
    envelope_response(envelope)
}

fn query_body(query: Option<&str>) -> Value {
    let Some(query) = query else {
        return Value::Null;
    };
    let mut object = Map::new();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let value = match key.as_ref() {
            "limit" | "offset" => value
                .parse::<u64>()
                .map(Value::from)
                .unwrap_or_else(|_| Value::String(value.into_owned())),
            _ => Value::String(value.into_owned()),
        };
        object.insert(key.into_owned(), value);
    }
    if object.is_empty() {
        Value::Null
    } else {
        Value::Object(object)
    }
}

/// The events WebSocket task. The server shutdown preempts the stream loop wherever it waits (a
/// send to a peer that stopped reading included); the courtesy `Close` is then bounded.
#[allow(clippy::too_many_arguments)]
async fn websocket_loop(
    mut socket: WebSocket,
    api: Arc<ClientApi>,
    dispatch: Arc<Semaphore>,
    peer_ip: IpAddr,
    token: Option<String>,
    origin: Option<String>,
    seed: ClientEnvelope<Value>,
    cancel: CancellationToken,
) {
    let cancelled = tokio::select! {
        biased;
        () = cancel.cancelled() => true,
        () = event_stream_loop(&mut socket, api, dispatch, peer_ip, token, origin, seed) => false,
    };
    if cancelled {
        let _ = tokio::time::timeout(WS_CLOSE_GRACE, socket.send(Message::Close(None))).await;
    }
}

async fn event_stream_loop(
    socket: &mut WebSocket,
    api: Arc<ClientApi>,
    dispatch: Arc<Semaphore>,
    peer_ip: IpAddr,
    token: Option<String>,
    origin: Option<String>,
    seed: ClientEnvelope<Value>,
) {
    let mut stream_request = seed
        .data
        .as_ref()
        .and_then(|data| serde_json::from_value::<ClientEventPage>(data.clone()).ok())
        .and_then(|page| page.cursor)
        .map(|cursor| ClientEventStreamRequest {
            stream_id: Some(cursor.stream_id),
            last_event_id: cursor.last_event_id,
            ..ClientEventStreamRequest::default()
        })
        .unwrap_or_default();

    if send_envelope(socket, &seed).await.is_err() {
        return;
    }
    let mut poll = tokio::time::interval(Duration::from_millis(POLL_INTERVAL_MS));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut heartbeat = tokio::time::interval(Duration::from_secs(HEARTBEAT_INTERVAL_SECS));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate ticks; the seed response already represents stream open.
    poll.tick().await;
    heartbeat.tick().await;

    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<ClientEventStreamRequest>(&text) {
                            Ok(next) => stream_request = next,
                            Err(_) => {
                                let envelope = transport_error(ClientErrorCode::InvalidState, "invalid event stream request");
                                let _ = send_envelope(socket, &envelope).await;
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(bytes))) => {
                        if socket.send(Message::Pong(bytes)).await.is_err() { break; }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                }
            }
            _ = poll.tick() => {
                // Gate the poll on the same dispatch budget so a fleet of live connections cannot
                // submit unbounded blocking tasks around the cap. A permit held per-poll (in the
                // closure) is released the moment the poll returns, so it cannot starve HTTP; when the
                // budget is saturated we simply SKIP this tick (transient backpressure) and retry next
                // cycle — events are cursor-recoverable, so nothing is dropped.
                let permit = match dispatch.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => continue,
                };
                let request = ClientRequest {
                    api_version: API_VERSION.to_string(),
                    method: Method::Get,
                    path: "/client/events/stream".into(),
                    session_token: token.clone(),
                    origin: origin.clone(),
                    csrf_token: None,
                    idempotency_key: None,
                    is_loopback_peer: peer_ip.is_loopback(),
                    body: serde_json::to_value(&stream_request).unwrap_or(Value::Null),
                };
                let worker_api = Arc::clone(&api);
                let envelope = match tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    worker_api.handle(request)
                }).await {
                    Ok(envelope) => envelope,
                    Err(_) => transport_error(ClientErrorCode::ModuleUnavailable, "event stream unavailable"),
                };
                if let Some(data) = envelope.data.as_ref() {
                    if let Ok(page) = serde_json::from_value::<ClientEventPage>(data.clone()) {
                        if let Some(cursor) = page.cursor.as_ref() {
                            stream_request.stream_id = Some(cursor.stream_id.clone());
                            stream_request.last_event_id = cursor.last_event_id.clone();
                        }
                        let noteworthy = !page.events.is_empty()
                            || page.dropped_count > 0
                            || page.rejected_count > 0
                            || page.redacted_count > 0
                            || page.raw_limit_reached
                            || page.response_limit_reached;
                        if noteworthy && send_envelope(socket, &envelope).await.is_err() { break; }
                    }
                } else {
                    let _ = send_envelope(socket, &envelope).await;
                    break;
                }
            }
            _ = heartbeat.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() { break; }
            }
        }
    }
}

// ── Tee T2 (CONTRACT-235): the LLM delta WS transport ────────────────────────────────────────

/// One pump-side stream subscription (set by inbound Text frames — never the query string).
struct DeltaSubscription {
    stream_key: String,
    from_seq: u64,
    /// The DTO terminal marker rides EVERY page after `Terminal` arrives; this only suppresses
    /// re-sending contentless duplicate pages (the FIRST post-terminal page always ships).
    terminal_sent: bool,
    /// Absent answers are delivered once per subscription request (an admitting `Begin` later
    /// resumes normal delivery — its pages read `absent: false`).
    absent_sent: bool,
}

async fn delta_stream_transport(
    State(state): State<TransportState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<Body>,
) -> Response {
    if !is_websocket_upgrade(request.headers()) {
        // Plain GET: the ordinary handle() path — consumes NO subscriber slot.
        return handle_http(
            state,
            peer.ip(),
            routes::PATH_LLM_DELTAS_STREAM.into(),
            request,
        )
        .await;
    }

    let (mut parts, _body) = request.into_parts();
    let headers = parts.headers.clone();
    let token = websocket_bearer(&headers);
    let origin = header_string(&headers, ORIGIN.as_str());
    let api_version = websocket_version(&headers);
    // The subscribe-time seed pass IS the initial re-auth anchor (§2.4: start-anchored — the
    // deadline is well-defined before any beat completes), so capture the beat-START instant
    // BEFORE dispatching the full handle() pass.
    let seed_start = tokio::time::Instant::now();
    let seed_request = ClientRequest {
        api_version,
        method: Method::Get,
        path: routes::PATH_LLM_DELTAS_STREAM.into(),
        session_token: token.clone(),
        origin: origin.clone(),
        csrf_token: None,
        idempotency_key: None,
        is_loopback_peer: peer.ip().is_loopback(),
        body: Value::Null,
    };
    // ONE full handle() seed pass — spawn_blocking + dispatch permit, the events-WS pattern
    // (see `event_stream_transport` for the permit-ownership rationale).
    let seed = match state.dispatch.clone().try_acquire_owned() {
        Ok(permit) => {
            let seed_api = Arc::clone(&state.api);
            match tokio::task::spawn_blocking(move || {
                let _permit = permit;
                seed_api.handle(seed_request)
            })
            .await
            {
                Ok(envelope) => envelope,
                Err(_) => transport_error(
                    ClientErrorCode::ModuleUnavailable,
                    "delta stream unavailable",
                ),
            }
        }
        Err(_) => transport_error(
            ClientErrorCode::ModuleUnavailable,
            "server at dispatch capacity",
        ),
    };
    if seed.is_err() {
        return envelope_response(seed);
    }

    // Subscriber permit: acquired by the async transport AFTER the successful seed, moved into
    // the pump, RAII-released on ANY exit including panic — handle() never touches it. Overflow
    // maps to the EXISTING stream_backpressure → 429 (refused at the seed stage, no upgrade);
    // a hub missing its detector/hold closure refuses with module_unavailable (fail closed).
    let Some(hub) = state.api.llm_delta_hub() else {
        return envelope_response(transport_error(
            ClientErrorCode::ModuleUnavailable,
            "llm delta hub not wired",
        ));
    };
    let permit = match hub.subscribe() {
        Ok(permit) => permit,
        Err(error) => return envelope_response(error_envelope(error)),
    };
    // Subscribe-time session lifetime cap (§2.11): resolved once, before the upgrade.
    let subscribe_now_ms = state.api.now_millis();
    let expires_at_ms = token
        .as_deref()
        .and_then(|t| state.api.session_expires_at(t));

    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };
    let api = Arc::clone(&state.api);
    let dispatch = state.dispatch.clone();
    // Taken BEFORE `on_upgrade`, so the window between axum's spawn and the callback is tracked.
    let tracked = state.ws.tasks.token();
    let cancel = state.ws.cancel.clone();
    ws.protocols([CLIENT_WS_PROTOCOL])
        .on_upgrade(move |socket| async move {
            let _tracked = tracked;
            let exit = delta_pump(
                socket,
                Arc::clone(&api),
                dispatch,
                peer.ip(),
                token,
                origin,
                hub,
                permit,
                seed,
                seed_start,
                expires_at_ms,
                subscribe_now_ms,
                cancel,
            )
            .await;
            #[cfg(feature = "test-support")]
            if let Some(observer) = api.delta_pump_observer() {
                observer(exit);
            }
            #[cfg(not(feature = "test-support"))]
            {
                let _ = (exit, api);
            }
        })
}

/// The tee T2 pump. Obligations (§2.4, arm count free): wake on the hub generation watch
/// (armed-then-recheck); service `socket.recv`; re-auth every CADENCE through the FULL
/// `handle()` pipeline on the blocking pool under a dispatch permit (anchor = the beat's START,
/// promoted ONLY on success; saturation = no in-beat retry, no anchor refresh); an auth-failure
/// verdict cuts IMMEDIATELY; the unconditional `sleep_until(anchor + REAUTH_MAX_AGE)` cut; the
/// subscribe-time `expires_at` cut; ping every beat with the pong required by the next beat;
/// socket-error legs cut within the beat. The server shutdown preempts the pump wherever it waits
/// and ends it with [`DeltaPumpExit::ServerShutdown`] (then the same bounded `Close`).
#[allow(clippy::too_many_arguments)]
async fn delta_pump(
    mut socket: WebSocket,
    api: Arc<ClientApi>,
    dispatch: Arc<Semaphore>,
    peer_ip: IpAddr,
    token: Option<String>,
    origin: Option<String>,
    hub: Arc<LlmDeltaHub>,
    permit: DeltaSubscriberPermit,
    seed: ClientEnvelope<Value>,
    seed_start: tokio::time::Instant,
    expires_at_ms: Option<u64>,
    subscribe_now_ms: u64,
    cancel: CancellationToken,
) -> DeltaPumpExit {
    // The RAII subscriber permit lives exactly as long as this pump — any return OR panic
    // unwind through this frame releases the slot.
    let _permit = permit;
    let timing = hub.timing();
    let codec = api.cursor_codec();
    let mut gen_rx = hub.generation_watch();
    let mut subscription: Option<DeltaSubscription> = None;

    // Seed envelope down the socket first (events-WS pattern).
    if send_envelope(&mut socket, &seed).await.is_err() {
        let _ = socket.send(Message::Close(None)).await;
        return DeltaPumpExit::PeerDead;
    }

    // Start-anchored re-auth deadline, seeded by the subscribe-time handle() pass. The anchor,
    // monotonic promotion and deadline are the production `ReauthDeadline` state machine (the
    // SAME code U-14 witnesses) — no parallel inline copy. It ticks in nanoseconds relative to
    // `seed_start` (byte-exact with `tokio::time::Instant`, which has ns resolution): the ns tick
    // reconstructs the Instant with no loss, so the cut timing is unchanged. `seed_start` is tick
    // 0 (the initial anchor).
    let deadline_base = seed_start;
    let ticks_since_base =
        |i: tokio::time::Instant| i.saturating_duration_since(deadline_base).as_nanos() as u64;
    let instant_at_ticks = |ticks: u64| deadline_base + Duration::from_nanos(ticks);
    let mut reauth_deadline = ReauthDeadline::seed(0, timing.reauth_max_age.as_nanos() as u64);
    // Session lifetime cap. An unresolvable session (revoked in the seed→upgrade window) cuts
    // immediately; an unrepresentably far expiry disables the arm (never a panic).
    let expiry_deadline: Option<tokio::time::Instant> = match expires_at_ms {
        None => Some(tokio::time::Instant::now()),
        Some(at) => tokio::time::Instant::now()
            .checked_add(Duration::from_millis(at.saturating_sub(subscribe_now_ms))),
    };

    let mut beat = tokio::time::interval(timing.cadence);
    beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate tick; the seed pass is beat zero.
    beat.tick().await;
    // FIX 5: correlate the pong. Only the Pong echoing the outstanding ping's monotonic nonce
    // clears the wait — an unsolicited / garbage Pong from a write-only half-open peer can no
    // longer keep a dead slot alive forever.
    let mut outstanding_ping: Option<u64> = None;
    let mut next_ping_id: u64 = 0;
    // FIX 2: the single in-flight detached re-auth for THIS connection. A re-auth that overruns
    // `allowance` detaches (the `spawn_blocking` closure keeps running and holds its shared
    // `dispatch` permit until `handle()` returns); we KEEP its JoinHandle here and refuse to start
    // a new re-auth beat while it is still unfinished, so a `handle()` slower than the cadence can
    // no longer accumulate `ceil(handle_time/cadence)` concurrent detached tasks each pinning a
    // permit. At most ONE dispatch permit per connection at a time — the pre-fix invariant.
    let mut reauth_inflight: Option<JoinHandle<ClientEnvelope<Value>>> = None;

    let pump = async {
        'pump: loop {
            // Armed-then-recheck: mark the current generation seen, THEN read pages — a publish
            // racing this point re-fires `changed()` on the next select.
            {
                let _ = gen_rx.borrow_and_update();
            }

            // FIX 1 / FIX 4: the most-imminent cut instant — the nearer of the start-anchored re-auth
            // deadline and the subscribe-time `expires_at`. A send must never outlive it, and a page
            // must never ship to a session already past it.
            let reauth_cut = instant_at_ticks(reauth_deadline.deadline());
            let imminent_cut = match expiry_deadline {
                Some(exp) => reauth_cut.min(exp),
                None => reauth_cut,
            };
            // The reason the imminent cut carries: `expires_at` only when it is the nearer bound.
            let imminent_reason = match expiry_deadline {
                Some(exp) if exp <= reauth_cut => DeltaPumpExit::ExpiresAt,
                _ => DeltaPumpExit::ReauthDeadline,
            };

            // FIX 4: gate delivery on the imminent cut — an already-past instant cuts NOW, before a
            // page can ship to an already-revoked / expired session (with the biased cut arms below,
            // this closes the unconditional-pre-select-delivery escape).
            if tokio::time::Instant::now() >= imminent_cut {
                break imminent_reason;
            }

            // FIX 1: bound the whole delivery (its `socket.send` + flush) by the imminent cut, so the
            // cut fires while a send is in flight. A peer that stops reading applies TCP backpressure;
            // without this bound the blocking send parks the pump forever and a revoked session keeps
            // receiving post-revocation pages. On elapse we STOP delivering and cut; the immediate
            // Close below still runs and the RAII subscriber permit still drops.
            match tokio::time::timeout_at(
                imminent_cut,
                deliver_pending(&mut socket, &hub, codec.as_deref(), &mut subscription),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(())) => break DeltaPumpExit::PeerDead,
                Err(_) => break imminent_reason,
            }

            tokio::select! {
                // FIX 4: biased — the cut arms (deadline / expiry) and the beat (which carries the
                // auth-failure and pong-timeout cuts) are polled BEFORE the deliver/recv arms, so a
                // due cut always wins over a ready page or a ready inbound frame.
                biased;
                // Unconditional revocation-cut deadline (start-anchored): fires on or off the beat
                // grid; a saturated / failed / overrunning beat never pushed the anchor, so this holds.
                _ = tokio::time::sleep_until(reauth_cut) => {
                    break DeltaPumpExit::ReauthDeadline;
                }
                // Subscribe-time session lifetime cap.
                _ = async { tokio::time::sleep_until(expiry_deadline.unwrap()).await },
                    if expiry_deadline.is_some() =>
                {
                    break DeltaPumpExit::ExpiresAt;
                }
                _ = beat.tick() => {
                    // FIX 3: observe ALREADY-ARRIVED frames before judging the pong deadline (keeps
                    // the pong-race fix), but CAP the drain per wake and always yield back to the
                    // select — an inbound flood can no longer starve the cut / deadline arms, and the
                    // per-frame error-envelope write is bounded per wake.
                    for _ in 0..DELTA_INBOUND_DRAIN_PER_BEAT {
                        match tokio::time::timeout(Duration::ZERO, socket.recv()).await {
                            Err(_) => break, // nothing buffered
                            Ok(incoming) => {
                                if let Err(exit) = handle_delta_socket_message(
                                    incoming,
                                    &mut socket,
                                    codec.as_deref(),
                                    &mut subscription,
                                    &mut outstanding_ping,
                                    imminent_cut,
                                    imminent_reason,
                                )
                                .await
                                {
                                    break 'pump exit;
                                }
                            }
                        }
                    }
                    // FIX 5: half-open detection — the pong echoing the PREVIOUS beat's ping nonce
                    // must have arrived by this beat (~2 beats wall from failure, B3(ii)); an
                    // uncorrelated Pong no longer clears the wait.
                    if outstanding_ping.is_some() {
                        break DeltaPumpExit::PongTimeout;
                    }
                    // Ping every beat with a fresh monotonic nonce; a ping-SEND error is the same
                    // dead-peer class (B3(ii)). Bound the send by the imminent cut so a non-reading
                    // peer cannot park the beat past the deadline.
                    let ping_id = next_ping_id;
                    next_ping_id = next_ping_id.wrapping_add(1);
                    match tokio::time::timeout_at(
                        imminent_cut,
                        socket.send(Message::Ping(ping_id.to_be_bytes().to_vec().into())),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => break DeltaPumpExit::PeerDead,
                        Err(_) => break imminent_reason,
                    }
                    outstanding_ping = Some(ping_id);
                    // Re-auth through the FULL handle() pipeline on the blocking pool under a dispatch
                    // permit. The anchor candidate is this beat's START instant, promoted ONLY on a
                    // successful verdict. A saturated permit neither retries in-beat nor refreshes the
                    // anchor — saturation fails CLOSED toward the deadline cut.
                    let beat_start = tokio::time::Instant::now();
                    // FIX 2: reclaim the slot once a prior detached re-auth has finished (its permit is
                    // already released), and while one is still outstanding COALESCE this beat's re-auth
                    // — no new permit, no anchor refresh — so the connection pins at most ONE dispatch
                    // permit at a time. Skipping does NOT touch the anchor, so the fail-closed deadline
                    // timing is unchanged and the unconditional cut still fires on schedule.
                    if let Some(inflight) = reauth_inflight.as_ref() {
                        if inflight.is_finished() {
                            reauth_inflight = None;
                        }
                    }
                    if reauth_inflight.is_none() {
                        match dispatch.clone().try_acquire_owned() {
                            Err(_) => {}
                            Ok(permit) => {
                                let request = ClientRequest {
                                    api_version: API_VERSION.to_string(),
                                    method: Method::Get,
                                    path: routes::PATH_LLM_DELTAS_STREAM.into(),
                                    session_token: token.clone(),
                                    origin: origin.clone(),
                                    csrf_token: None,
                                    idempotency_key: None,
                                    is_loopback_peer: peer_ip.is_loopback(),
                                    body: Value::Null,
                                };
                                let worker_api = Arc::clone(&api);
                                // Bound the re-auth join by `allowance` via a MUTABLE borrow of the
                                // JoinHandle so an overrun can KEEP the handle (the task detaches and
                                // holds its permit until handle() returns, but we still track it to
                                // coalesce the next beat) instead of dropping it. An overrun does NOT
                                // refresh the anchor (fail-closed): the unconditional deadline still
                                // fires on schedule.
                                let mut join = tokio::task::spawn_blocking(move || {
                                    let _permit = permit;
                                    worker_api.handle(request)
                                });
                                match tokio::time::timeout(timing.allowance, &mut join).await {
                                    Ok(Ok(envelope)) if envelope.is_ok() => {
                                        // Promote the anchor to this beat's START (monotonic — an
                                        // out-of-order older success never regresses it).
                                        reauth_deadline
                                            .record_success_start(ticks_since_base(beat_start));
                                    }
                                    // A failure verdict (revocation/expiry/scope loss/kill switch) or a
                                    // panic escaping handle(): cut IMMEDIATELY (§2.4 A1).
                                    Ok(Ok(_)) | Ok(Err(_)) => break DeltaPumpExit::AuthFailureImmediate,
                                    // Re-auth overran `allowance`: KEEP the detached handle so the next
                                    // beat coalesces until it finishes (one permit at a time); no anchor
                                    // refresh; fail closed toward the deadline cut.
                                    Err(_) => reauth_inflight = Some(join),
                                }
                            }
                        }
                    }
                }
                changed = gen_rx.changed() => {
                    if changed.is_err() {
                        // Hub dropped (teardown): end the pump as an orderly close.
                        break DeltaPumpExit::PeerClosed;
                    }
                }
                incoming = socket.recv() => {
                    if let Err(exit) = handle_delta_socket_message(
                        incoming,
                        &mut socket,
                        codec.as_deref(),
                        &mut subscription,
                        &mut outstanding_ping,
                        imminent_cut,
                        imminent_reason,
                    )
                    .await
                    {
                        break exit;
                    }
                }
            }
        }
    };
    let exit = tokio::select! {
        biased;
        () = cancel.cancelled() => DeltaPumpExit::ServerShutdown,
        exit = pump => exit,
    };
    // Immediate cut: close without flushing any queued page — no delta frame after the close.
    // Bound the courtesy Close by `allowance` so a non-reading peer cannot park the pump (and
    // hold its RAII subscriber slot) after the cut has been decided.
    let _ = tokio::time::timeout(timing.allowance, socket.send(Message::Close(None))).await;
    exit
}

/// Handle one inbound socket message for the delta pump. `Err(exit)` = cut with that reason.
///
/// Text frames carry the stream-selection/resume request ([`LlmDeltaStreamRequest`],
/// both-or-neither — never the query string); an invalid request is REJECTED with an error
/// envelope while the socket stays up. Close/`None` ⇒ `peer_closed`; a recv or reply-send
/// error ⇒ `peer_dead` (B3(ii)).
///
/// FIX 1: EVERY reply this performs — the invalid-request error envelope AND the Ping→Pong echo —
/// is bounded by `imminent_cut`, the pump's most-imminent re-auth/expiry cut instant. A peer that
/// stops reading its socket and floods inbound invalid-Text / Ping frames drives these replies into
/// TCP backpressure; without the bound the reply-send parks the pump inside this function, the
/// `select!` stops being polled, and the re-auth deadline / expiry / auth-failure cut arms never
/// fire — a revoked session lives unbounded and leaks its RAII subscriber permit. On elapse the
/// reply is abandoned and the pump is cut with `imminent_reason` (the peer that will not accept our
/// replies is exactly the peer we must cut). A send that ERRORS (not merely times out) is still the
/// dead-peer class ⇒ `peer_dead`.
async fn handle_delta_socket_message(
    incoming: Option<Result<Message, axum::Error>>,
    socket: &mut WebSocket,
    codec: Option<&dyn ClientCursorCodec>,
    subscription: &mut Option<DeltaSubscription>,
    outstanding_ping: &mut Option<u64>,
    imminent_cut: tokio::time::Instant,
    imminent_reason: DeltaPumpExit,
) -> Result<(), DeltaPumpExit> {
    match incoming {
        Some(Ok(Message::Text(text))) => {
            match serde_json::from_str::<LlmDeltaStreamRequest>(&text)
                .map_err(|_| {
                    ClientError::new(
                        ClientErrorCode::InvalidState,
                        "invalid delta stream request",
                    )
                })
                .and_then(|request| resolve_stream_request(codec, &request))
            {
                Ok((stream_key, from_seq)) => {
                    *subscription = Some(DeltaSubscription {
                        stream_key,
                        from_seq,
                        terminal_sent: false,
                        absent_sent: false,
                    });
                    Ok(())
                }
                Err(error) => {
                    // Reject the REQUEST (both-or-neither shape, cross-domain or tampered
                    // cursor, plaintext↔sealed key mismatch); the error envelope is the
                    // answer and the socket stays up. FIX 1: bound the reply by `imminent_cut`
                    // so a non-reading peer's backpressure cannot park the pump past the cut.
                    match tokio::time::timeout_at(
                        imminent_cut,
                        send_envelope(socket, &error_envelope(error)),
                    )
                    .await
                    {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(())) => Err(DeltaPumpExit::PeerDead),
                        Err(_) => Err(imminent_reason),
                    }
                }
            }
        }
        Some(Ok(Message::Ping(bytes))) => {
            // FIX 1: bound the Pong echo by `imminent_cut` — an inbound Ping flood from a peer that
            // stops reading must not park the pump inside this reply-send past the cut.
            match tokio::time::timeout_at(imminent_cut, socket.send(Message::Pong(bytes))).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(DeltaPumpExit::PeerDead),
                Err(_) => Err(imminent_reason),
            }
        }
        Some(Ok(Message::Pong(bytes))) => {
            // FIX 5: only the Pong echoing the OUTSTANDING ping's monotonic nonce clears the
            // wait; an unsolicited or garbage Pong (a write-only half-open peer) does not, so a
            // peer that never answers the actual ping is still cut at the pong deadline.
            if let Some(expected) = *outstanding_ping {
                if bytes.len() >= 8
                    && u64::from_be_bytes(bytes[..8].try_into().unwrap()) == expected
                {
                    *outstanding_ping = None;
                }
            }
            Ok(())
        }
        Some(Ok(Message::Binary(_))) => Ok(()),
        Some(Ok(Message::Close(_))) | None => Err(DeltaPumpExit::PeerClosed),
        Some(Err(_)) => Err(DeltaPumpExit::PeerDead),
    }
}

/// Drain noteworthy pages for the live subscription. Pages are assembled ONLY by
/// `hub.read_page` (release-gated; the ≤64-KiB copy happens under the per-stream lock inside
/// it) and the socket send happens AFTER that lock is released (`read_page` returns an owned
/// page). Bounded per wake; the generation watch re-fires for anything left over.
async fn deliver_pending(
    socket: &mut WebSocket,
    hub: &LlmDeltaHub,
    codec: Option<&dyn ClientCursorCodec>,
    subscription: &mut Option<DeltaSubscription>,
) -> Result<(), ()> {
    let Some(sub) = subscription.as_mut() else {
        return Ok(());
    };
    for _ in 0..64 {
        let page = hub.read_page(&sub.stream_key, sub.from_seq);
        let noteworthy = !page.deltas.is_empty()
            || (page.terminal.is_some() && !sub.terminal_sent)
            || (page.absent && !sub.absent_sent);
        if !noteworthy {
            return Ok(());
        }
        if let Some(last) = page.deltas.last() {
            sub.from_seq = last.to_seq.saturating_add(1);
        }
        if page.terminal.is_some() {
            sub.terminal_sent = true;
        }
        sub.absent_sent = page.absent;
        let wire = LlmDeltaWirePage::seal_from(page, codec);
        let value = serde_json::to_value(&wire).map_err(|_| ())?;
        let envelope = ClientEnvelope::ok(new_transport_request_id(), value, vec![]);
        send_envelope(socket, &envelope).await?;
    }
    Ok(())
}

async fn send_envelope(socket: &mut WebSocket, envelope: &ClientEnvelope<Value>) -> Result<(), ()> {
    let encoded = serde_json::to_string(envelope).map_err(|_| ())?;
    socket
        .send(Message::Text(encoded.into()))
        .await
        .map_err(|_| ())
}

pub(crate) fn envelope_response(envelope: ClientEnvelope<Value>) -> Response {
    let status = envelope
        .error
        .as_ref()
        .map(|error| status_for(&error.code))
        .unwrap_or(StatusCode::OK);
    (status, Json(envelope)).into_response()
}

fn status_for(code: &ClientErrorCode) -> StatusCode {
    match code {
        ClientErrorCode::Unauthenticated
        | ClientErrorCode::SessionExpired
        | ClientErrorCode::InvalidBootstrapCode => StatusCode::UNAUTHORIZED,
        ClientErrorCode::CsrfRequired
        | ClientErrorCode::CsrfInvalid
        | ClientErrorCode::OriginNotAllowed
        | ClientErrorCode::RemoteBindForbidden
        | ClientErrorCode::ReplyNotAuthorized
        | ClientErrorCode::Forbidden => StatusCode::FORBIDDEN,
        ClientErrorCode::UnknownRoute | ClientErrorCode::NotFound => StatusCode::NOT_FOUND,
        ClientErrorCode::RequestTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ClientErrorCode::ModuleUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        ClientErrorCode::StreamBackpressure | ClientErrorCode::IdempotencyCapacity => {
            StatusCode::TOO_MANY_REQUESTS
        }
        ClientErrorCode::IdempotencyInProgress
        | ClientErrorCode::IdempotencyConflict
        | ClientErrorCode::InvalidState
        | ClientErrorCode::AlreadyExists => StatusCode::CONFLICT,
        ClientErrorCode::ProjectionRejected => StatusCode::UNPROCESSABLE_ENTITY,
        ClientErrorCode::UnsupportedApiVersion
        | ClientErrorCode::IdempotencyRequired
        | ClientErrorCode::InvalidRequest
        | ClientErrorCode::Unknown => StatusCode::BAD_REQUEST,
    }
}

fn transport_error(code: ClientErrorCode, message: &'static str) -> ClientEnvelope<Value> {
    error_envelope(ClientError::new(code, message))
}

fn error_envelope(error: ClientError) -> ClientEnvelope<Value> {
    ClientEnvelope::error(new_transport_request_id(), error, vec![])
}

fn new_transport_request_id() -> String {
    format!("req_{}", uuid::Uuid::new_v4().simple())
}

fn header_string(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    header_string(headers, AUTHORIZATION.as_str())
        .and_then(|value| value.strip_prefix("Bearer ").map(str::to_owned))
        .filter(|value| !value.is_empty())
}

fn websocket_bearer(headers: &HeaderMap) -> Option<String> {
    header_string(headers, SEC_WEBSOCKET_PROTOCOL.as_str()).and_then(|value| {
        value.split(',').map(str::trim).find_map(|protocol| {
            protocol
                .strip_prefix(BEARER_PROTOCOL_PREFIX)
                .filter(|token| !token.is_empty())
                .map(str::to_owned)
        })
    })
}

fn websocket_version(headers: &HeaderMap) -> String {
    let offered = header_string(headers, SEC_WEBSOCKET_PROTOCOL.as_str()).unwrap_or_default();
    if offered
        .split(',')
        .map(str::trim)
        .any(|p| p == CLIENT_WS_PROTOCOL)
    {
        API_VERSION.to_string()
    } else {
        "unsupported-websocket-protocol".to_string()
    }
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get("upgrade")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
}

fn set_accepted_nodelay(tcp: &mut tokio::net::TcpStream) {
    let _ = tcp.set_nodelay(true);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    async fn idle_server() -> ClientApiServer {
        ClientApiServer::bind_local_factory(0, |addr| {
            let mut config = crate::ClientApiConfig::default();
            config.allowed_origins = vec![format!("http://{addr}")];
            Arc::new(ClientApi::new(config))
        })
        .await
        .expect("bind")
    }

    /// A tracked stand-in for an upgraded WebSocket task that is still closing: once the
    /// server cancels its WebSocket tasks it waits for `release`, then sets `done`.
    fn closing_ws_task(server: &ClientApiServer, release: Arc<Notify>, done: Arc<AtomicBool>) {
        let cancel = server.ws.cancel.clone();
        server.ws.tasks.spawn(async move {
            cancel.cancelled().await;
            release.notified().await;
            done.store(true, Ordering::SeqCst);
        });
    }

    /// MODULE-001-AC-30: `shutdown_ingress` joins the upgraded WebSocket tasks, it does not
    /// only cancel them: a task that is still closing keeps the call waiting (within its
    /// budget), and `ws_joined` is reported only once the task has ended.
    #[tokio::test(flavor = "current_thread")]
    async fn module_001_ac30_shutdown_ingress_waits_for_every_ws_task() {
        let server = idle_server().await;
        let ws = server.ws.clone();
        let (release, done) = (Arc::new(Notify::new()), Arc::new(AtomicBool::new(false)));
        closing_ws_task(&server, release.clone(), done.clone());

        let call = tokio::spawn(server.shutdown_ingress(Duration::from_secs(10)));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !ws.cancel.is_cancelled() {
            assert!(
                std::time::Instant::now() < deadline,
                "the WebSocket tasks were cancelled"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !call.is_finished(),
            "shutdown_ingress waits for the task that is still closing"
        );

        release.notify_one();
        let ingress = call.await.unwrap();
        assert!(ingress.ws_joined);
        assert!(
            done.load(Ordering::SeqCst),
            "the task had ended when shutdown_ingress returned"
        );
        assert!(ws.tasks.is_empty());
    }

    /// MODULE-001-AC-30: a WebSocket task still running at the deadline is reported
    /// (`ws_joined == false`), not waited for past the budget.
    #[tokio::test(flavor = "current_thread")]
    async fn module_001_ac30_shutdown_ingress_reports_a_ws_task_past_its_budget() {
        let server = idle_server().await;
        let ws = server.ws.clone();
        let (release, done) = (Arc::new(Notify::new()), Arc::new(AtomicBool::new(false)));
        closing_ws_task(&server, release.clone(), done.clone());

        let ingress = server.shutdown_ingress(Duration::from_millis(200)).await;
        assert!(!ingress.ws_joined, "the task outlived the budget");
        assert!(!done.load(Ordering::SeqCst));
        assert_eq!(ws.tasks.len(), 1);
        release.notify_one();
    }

    async fn in_process_server() -> ClientApiServer {
        let config = crate::ClientApiConfig {
            session_admission: SessionAdmission::InProcessOnly,
            ..crate::ClientApiConfig::default()
        };
        ClientApiServer::bind(Arc::new(ClientApi::new(config)), 0)
            .await
            .expect("bind an in-process listener")
    }

    /// `GET /client/health` with `headers`; the raw response.
    async fn raw_health(addr: SocketAddr, headers: &[(&str, &str)]) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let mut request =
            format!("GET /client/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write the request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read the response");
        String::from_utf8_lossy(&response).into_owned()
    }

    fn header_in(head: &str, name: &str) -> Option<String> {
        head.split("\r\n").skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    }

    /// Serve `listener` until aborted: record each request head and answer it with
    /// `respond(head)`.
    fn respond_with(
        listener: TcpListener,
        respond: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> (Arc<std::sync::Mutex<Vec<String>>>, JoinHandle<()>) {
        let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&heads);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let response = respond(&head);
                seen.lock().unwrap().push(head);
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (heads, task)
    }

    fn proof_response(proof: &str) -> String {
        format!("HTTP/1.1 204 No Content\r\n{LISTENER_PROOF_HEADER}: {proof}\r\nconnection: close\r\n\r\n")
    }

    /// MODULE-001-AC-32 (ADR 2026-10-03 D3): a live in-process listener passes its own
    /// re-verification. The transport answers a well-formed challenge on `GET /client/health`
    /// with `204` and the key's proof; with an `Origin`, or with a malformed challenge, the
    /// request is not a challenge and the gate chain answers it as before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn module_001_ac32_an_in_process_listener_answers_its_own_challenge() {
        let server = in_process_server().await;
        let addr = server.local_addr();
        assert!(server.is_serving());
        assert!(server.answers_challenge(Duration::from_secs(5)).await);

        let key = server
            .listener_key
            .clone()
            .expect("an in-process listener has a key");
        let nonce = "5a".repeat(32);
        let answered = raw_health(addr, &[(LISTENER_CHALLENGE_HEADER, &nonce)]).await;
        assert!(answered.starts_with("HTTP/1.1 204 "), "{answered}");
        assert_eq!(
            header_in(&answered, LISTENER_PROOF_HEADER),
            key.answer(&nonce),
            "{answered}"
        );

        let with_origin = raw_health(
            addr,
            &[
                (LISTENER_CHALLENGE_HEADER, &nonce),
                ("Origin", &format!("http://{addr}")),
            ],
        )
        .await;
        assert!(with_origin.starts_with("HTTP/1.1 403 "), "{with_origin}");
        assert!(with_origin.contains("origin_not_allowed"), "{with_origin}");
        assert_eq!(header_in(&with_origin, LISTENER_PROOF_HEADER), None);

        let malformed = raw_health(addr, &[(LISTENER_CHALLENGE_HEADER, "5a5a")]).await;
        assert!(malformed.starts_with("HTTP/1.1 200 "), "{malformed}");
        assert_eq!(header_in(&malformed, LISTENER_PROOF_HEADER), None);

        server.shutdown().await.expect("shutdown");
    }

    /// MODULE-001-AC-32: the daemon's same-user listener is unchanged. It has no key, never
    /// passes a re-verification, and answers a challenge-carrying health request with the
    /// health envelope and no proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn module_001_ac32_a_same_user_listener_ignores_the_challenge() {
        let server = idle_server().await;
        assert!(server.listener_key.is_none());
        assert!(!server.answers_challenge(Duration::from_secs(5)).await);
        let response = raw_health(
            server.local_addr(),
            &[(LISTENER_CHALLENGE_HEADER, &"5a".repeat(32))],
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert_eq!(header_in(&response, LISTENER_PROOF_HEADER), None);
        let body: Value =
            serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap_or_default())
                .expect("a JSON envelope");
        assert!(
            body.get("data").is_some_and(|data| !data.is_null()),
            "{body}"
        );
        server.shutdown().await.expect("shutdown");
    }

    /// MODULE-001-AC-32 (ADR 2026-10-03 D3): when the socket at the listener's address belongs to
    /// someone else (an app that bound the port after the OS reclaimed ours), the
    /// re-verification fails, however that responder answers: plain HTTP, the challenge echoed
    /// as the proof, or a proof under a key of its own. What reached each responder is the
    /// challenge alone, with no credential.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn module_001_ac32_a_responder_without_the_listener_key_fails_the_challenge() {
        let mut server = in_process_server().await;
        let own = server.local_addr();

        let plain = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let plain_addr = plain.local_addr().expect("addr");
        let (plain_heads, plain_task) = respond_with(plain, |_| {
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}".to_owned()
        });
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let echo_addr = echo.local_addr().expect("addr");
        let (echo_heads, echo_task) = respond_with(echo, |head| {
            proof_response(&header_in(head, LISTENER_CHALLENGE_HEADER).unwrap_or_default())
        });
        let other_key = ListenerKey::generate();
        let forged = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let forged_addr = forged.local_addr().expect("addr");
        let (forged_heads, forged_task) = respond_with(forged, move |head| {
            let challenge = header_in(head, LISTENER_CHALLENGE_HEADER).unwrap_or_default();
            proof_response(&other_key.answer(&challenge).unwrap_or_default())
        });

        for (squatter, heads) in [
            (plain_addr, &plain_heads),
            (echo_addr, &echo_heads),
            (forged_addr, &forged_heads),
        ] {
            // The address this listener names now leads to the responder.
            server.local_addr = squatter;
            assert!(server.is_serving());
            assert!(
                !server.answers_challenge(Duration::from_secs(5)).await,
                "{squatter} passed the re-verification without the listener's key"
            );
            let heads = heads.lock().unwrap().clone();
            assert_eq!(
                heads.len(),
                1,
                "the challenge reached {squatter}: {heads:?}"
            );
            let head = &heads[0];
            assert!(
                head.starts_with("GET /client/health HTTP/1.1\r\n"),
                "{head}"
            );
            let challenge = header_in(head, LISTENER_CHALLENGE_HEADER).expect("a challenge");
            assert!(
                challenge.len() == 64 && challenge.bytes().all(|b| b.is_ascii_hexdigit()),
                "{head}"
            );
            let lower = head.to_ascii_lowercase();
            for credential in [
                "authorization",
                "bearer",
                "cookie",
                "x-csrf-token",
                "sec-websocket-protocol",
            ] {
                assert!(!lower.contains(credential), "{credential} in {head}");
            }
        }

        server.local_addr = own;
        assert!(server.answers_challenge(Duration::from_secs(5)).await);
        for task in [plain_task, echo_task, forged_task] {
            task.abort();
        }
        server.shutdown().await.expect("shutdown");
    }

    /// MODULE-001-AC-32: a listener whose serve task has ended fails its re-verification without
    /// sending a challenge, even when the port now answers with this listener's own proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn module_001_ac32_a_listener_whose_serve_task_ended_is_not_probed() {
        let mut server = in_process_server().await;
        let addr = server.local_addr();
        let key = server.listener_key.clone().expect("key");
        let _ = server
            .shutdown
            .take()
            .expect("the shutdown sender")
            .send(());
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while server.is_serving() {
            assert!(std::time::Instant::now() < deadline, "the serve task ended");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let rebound = TcpListener::bind(addr).await.expect("the freed port");
        let (heads, task) = respond_with(rebound, move |head| {
            let challenge = header_in(head, LISTENER_CHALLENGE_HEADER).unwrap_or_default();
            proof_response(&key.answer(&challenge).unwrap_or_default())
        });
        assert!(!server.answers_challenge(Duration::from_secs(5)).await);
        assert!(
            heads.lock().unwrap().is_empty(),
            "no challenge is sent once the serve task ended"
        );
        task.abort();
    }

    #[test]
    fn query_values_are_bounded_typed_dtos() {
        assert_eq!(
            query_body(Some("limit=4&agent_id=a%2Fb")),
            serde_json::json!({"limit": 4, "agent_id": "a/b"})
        );
    }

    #[test]
    fn websocket_token_is_not_read_from_query_or_authorization() {
        let mut headers = HeaderMap::new();
        headers.insert(
            SEC_WEBSOCKET_PROTOCOL,
            format!("{CLIENT_WS_PROTOCOL}, {BEARER_PROTOCOL_PREFIX}abc123")
                .parse()
                .unwrap(),
        );
        headers.insert(AUTHORIZATION, "Bearer ignored".parse().unwrap());
        assert_eq!(websocket_bearer(&headers).as_deref(), Some("abc123"));
        assert_eq!(websocket_version(&headers), API_VERSION);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn accepted_tcp_connections_enable_nodelay() {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await });
        let (mut accepted, _) = listener.accept().await.expect("accept");
        set_accepted_nodelay(&mut accepted);
        assert!(accepted.nodelay().expect("nodelay"));
        let _ = client.await;
    }
}
