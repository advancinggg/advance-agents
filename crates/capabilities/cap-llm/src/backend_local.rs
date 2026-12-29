//! OSS supervised-sidecar C236 client (MODULE-009-AC-23).

use std::io::{BufReader, Read, Write};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use advance_shared_types::inference::{
    decode_vision_frame_message, has_vision_frame_messages, strip_vision_frame_messages,
    InferenceBackendError, InferenceBackendPort, InferenceBackendRegistry, InferenceChatRequest,
    InferenceChatResponse, InferenceEmbedRequest, InferenceEmbedResponse, InferenceStream,
    InferenceStreamClass, InferenceStreamHead, InferenceTextDelta, InferenceToolCall,
    InferenceToolCallDelta, LocalHttpRequest, LocalInferenceTransportPolicy, NormalizedUsage,
    SidecarHandoff,
};
use async_trait::async_trait;
use serde_json::{json, Value};

use advance_shared_types::process_policy::{ProcessPolicy, SpawnSite};
use cap_http::DefaultLocalInferenceTransport;

use crate::error::LlmError;
use crate::providers::openai::OpenAiAdapter;
use crate::providers::sse::FrameSplitter;
use crate::providers::ProviderAdapter;

#[async_trait]
pub trait SidecarSupervisor: Send + Sync {
    async fn handoff(&self, provider_id: &str) -> Result<SidecarHandoff, InferenceBackendError>;
}

/// Test/in-process supervisor: returns a pre-bound loopback address.
pub struct StaticHandoffSupervisor {
    pub handoff: SidecarHandoff,
}

#[async_trait]
impl SidecarSupervisor for StaticHandoffSupervisor {
    async fn handoff(&self, _provider_id: &str) -> Result<SidecarHandoff, InferenceBackendError> {
        Ok(self.handoff.clone())
    }
}

/// Production supervisor: same loopback as spawn, refused if the child has died.
pub struct OwnedHandoffSupervisor {
    pub handoff: SidecarHandoff,
    pub child: Arc<SupervisedChild>,
}

#[async_trait]
impl SidecarSupervisor for OwnedHandoffSupervisor {
    async fn handoff(&self, _provider_id: &str) -> Result<SidecarHandoff, InferenceBackendError> {
        if self.child.exited() {
            return Err(InferenceBackendError::local_transport(
                "sidecar process exited (stale hand-off)",
            ));
        }
        Ok(self.handoff.clone())
    }
}

/// One live sidecar the daemon already owns. Re-applying the same command keeps this process.
struct HeldSidecar {
    provider_id: String,
    command: String,
    args: Vec<String>,
    handoff: SidecarHandoff,
    child: Arc<SupervisedChild>,
}

/// Sidecar processes the running daemon can start after boot.
///
/// `backends` is the gateway's registry lock: a chat lookup and an apply share it.
/// Applying the same command and args of a still-running child does not spawn again.
pub struct SidecarTable {
    apply_lock: Mutex<()>,
    backends: Arc<RwLock<InferenceBackendRegistry>>,
    holds: Mutex<Vec<HeldSidecar>>,
}

impl SidecarTable {
    pub fn new(backends: Arc<RwLock<InferenceBackendRegistry>>) -> Self {
        Self {
            apply_lock: Mutex::new(()),
            backends,
            holds: Mutex::new(Vec::new()),
        }
    }

    pub fn remember(
        &self,
        provider_id: impl Into<String>,
        command: impl Into<String>,
        args: Vec<String>,
        handoff: SidecarHandoff,
        child: Arc<SupervisedChild>,
    ) {
        let mut holds = self.holds.lock().unwrap_or_else(|e| e.into_inner());
        let provider_id = provider_id.into();
        holds.retain(|h| h.provider_id != provider_id);
        holds.push(HeldSidecar {
            provider_id,
            command: command.into(),
            args,
            handoff,
            child,
        });
    }

    pub fn children(&self) -> Vec<Arc<SupervisedChild>> {
        self.holds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|h| Arc::clone(&h.child))
            .collect()
    }

    /// Start `command` for `provider_id`, or keep the process already serving that spec.
    /// `Err` means nothing is listening; the registry then answers `sidecar-not-started`.
    pub fn apply(
        &self,
        provider_id: &str,
        command: &str,
        args: &[String],
        embedding_model: Option<&str>,
        policy: ProcessPolicy,
    ) -> Result<(), ()> {
        let _guard = self.apply_lock.lock().unwrap_or_else(|e| e.into_inner());
        let embedding = embedding_model.map(str::to_string);
        {
            let holds = self.holds.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = holds.iter().find(|h| h.provider_id == provider_id) {
                if existing.command == command && existing.args == args && !existing.child.exited()
                {
                    let handoff = existing.handoff.clone();
                    let child = Arc::clone(&existing.child);
                    drop(holds);
                    self.insert_client(provider_id, embedding, handoff, child);
                    return Ok(());
                }
            }
        }
        let sup = ProcessSupervisor {
            command: command.to_string(),
            args: args.to_vec(),
        };
        match sup.spawn_with_policy(policy) {
            Ok((handoff, child)) => {
                let child = Arc::new(child);
                self.insert_client(provider_id, embedding, handoff.clone(), Arc::clone(&child));
                let mut holds = self.holds.lock().unwrap_or_else(|e| e.into_inner());
                holds.retain(|h| h.provider_id != provider_id);
                holds.push(HeldSidecar {
                    provider_id: provider_id.to_string(),
                    command: command.to_string(),
                    args: args.to_vec(),
                    handoff,
                    child,
                });
                Ok(())
            }
            Err(_) => {
                self.backends
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        provider_id.to_string(),
                        Arc::new(FailedSpawnBackend {
                            reason: "sidecar-not-started".into(),
                        }),
                    );
                Err(())
            }
        }
    }

    /// Stop the process and drop the backend. A provider that no longer has a sidecar
    /// must not keep answering through the old loopback.
    pub fn release(&self, provider_id: &str) {
        let _guard = self.apply_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.holds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|h| h.provider_id != provider_id);
        let _ = self
            .backends
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(provider_id);
    }

    fn insert_client(
        &self,
        provider_id: &str,
        embedding_model: Option<String>,
        handoff: SidecarHandoff,
        child: Arc<SupervisedChild>,
    ) {
        self.backends
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                provider_id.to_string(),
                Arc::new(SidecarClient {
                    policy: Arc::new(DefaultLocalInferenceTransport),
                    supervisor: Arc::new(OwnedHandoffSupervisor { handoff, child }),
                    provider_id: provider_id.to_string(),
                    embedding_model,
                }),
            );
    }
}

/// Fail-closed port that carries the spawn/handshake error (not a bare Unwired).
pub struct FailedSpawnBackend {
    pub reason: String,
}

#[async_trait]
impl InferenceBackendPort for FailedSpawnBackend {
    async fn chat(
        &self,
        _req: InferenceChatRequest,
    ) -> Result<InferenceChatResponse, InferenceBackendError> {
        Err(InferenceBackendError::Provider(self.reason.clone()))
    }
    async fn embed(
        &self,
        _req: InferenceEmbedRequest,
    ) -> Result<InferenceEmbedResponse, InferenceBackendError> {
        Err(InferenceBackendError::Provider(self.reason.clone()))
    }
    async fn start_stream(
        &self,
        _req: InferenceChatRequest,
    ) -> Result<(InferenceStreamHead, Box<dyn InferenceStream>), InferenceBackendError> {
        Err(InferenceBackendError::Provider(self.reason.clone()))
    }
    fn is_wired(&self) -> bool {
        false
    }
}

/// Spawns `command` and reads `PORT=<n>` from stdout.
pub struct ProcessSupervisor {
    pub command: String,
    pub args: Vec<String>,
}

/// RAII owner of a sidecar OS process. `Sync` so the composition root can
/// hold `Arc<SupervisedChild>` on `LlmGateway` for the daemon lifetime.
pub struct SupervisedChild {
    child: Mutex<Option<Child>>,
    pid: u32,
    dead: std::sync::atomic::AtomicBool,
}

impl SupervisedChild {
    /// OS pid of the spawned sidecar (process-group leader).
    pub fn pid(&self) -> u32 {
        self.pid
    }

    fn reap_group(&self) {
        #[cfg(unix)]
        unsafe {
            libc::kill(-(self.pid as i32), libc::SIGKILL);
        }
    }

    /// Peek whether the child has exited WITHOUT reaping. A zombie still
    /// holds its PGID, so a later `kill(-pid)` cannot land on a recycled group.
    /// `Err(errno)` is a `waitid` failure — the caller must not reap.
    #[cfg(unix)]
    fn exited_unreaped(pid: u32) -> Result<bool, i32> {
        unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let rc = libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            );
            if rc != 0 {
                return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1));
            }
            Ok(info.si_pid() != 0)
        }
    }

    /// True if the OS process has already exited. Sticky: a reaped pid is
    /// never treated as live, and the process group is signalled once, while
    /// the zombie still owns the PGID.
    pub fn exited(&self) -> bool {
        if self.dead.load(std::sync::atomic::Ordering::SeqCst) {
            return true;
        }
        let mut guard = self.child.lock().unwrap_or_else(|p| p.into_inner());
        if self.dead.load(std::sync::atomic::Ordering::SeqCst) {
            return true;
        }
        if guard.as_ref().is_none() {
            self.dead.store(true, std::sync::atomic::Ordering::SeqCst);
            return true;
        }

        #[cfg(unix)]
        {
            match Self::exited_unreaped(self.pid) {
                Ok(false) => false,
                Ok(true) => {
                    self.reap_group();
                    self.dead.store(true, std::sync::atomic::Ordering::SeqCst);
                    if let Some(mut child) = guard.take() {
                        let _ = child.wait();
                    }
                    true
                }
                Err(errno) => {
                    // Never try_wait here: that reaps a zombie leader and then
                    // Drop skips killpg, leaving any remaining group members.
                    // ECHILD: kernel has nothing to wait on — mark dead, no killpg.
                    // EINTR / other: leave the child owned; retry on the next poll.
                    if errno == libc::ECHILD {
                        let _ = guard.take();
                        self.dead.store(true, std::sync::atomic::Ordering::SeqCst);
                        true
                    } else {
                        false
                    }
                }
            }
        }

        #[cfg(not(unix))]
        {
            let dead = match guard.as_mut() {
                Some(child) => match child.try_wait() {
                    Ok(None) => false,
                    Ok(Some(_)) | Err(_) => true,
                },
                None => true,
            };
            if dead {
                let _ = guard.take();
                self.dead.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            dead
        }
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        let mut guard = self.child.lock().unwrap_or_else(|p| p.into_inner());
        if !self.dead.load(std::sync::atomic::Ordering::SeqCst) {
            self.reap_group();
            self.dead.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

const PORT_HANDOFF_TIMEOUT: Duration = Duration::from_secs(20);

impl ProcessSupervisor {
    /// Unchanged behaviour: [`Self::spawn_with_policy`] with [`ProcessPolicy::Allow`].
    pub fn spawn(&self) -> Result<(SidecarHandoff, SupervisedChild), InferenceBackendError> {
        self.spawn_with_policy(ProcessPolicy::Allow)
    }

    /// Under `Forbid`: `Err(InferenceBackendError::LocalTransport("process_forbidden: this host
    /// forbids child processes (local sidecar)"))` before any other check; nothing is spawned.
    pub fn spawn_with_policy(
        &self,
        policy: ProcessPolicy,
    ) -> Result<(SidecarHandoff, SupervisedChild), InferenceBackendError> {
        policy
            .check(SpawnSite::LocalSidecar)
            .map_err(|f| InferenceBackendError::local_transport(f.to_string()))?;
        if !std::path::Path::new(&self.command).is_absolute() {
            return Err(InferenceBackendError::local_transport(
                "sidecar.command must be an absolute path",
            ));
        }
        if let Err(f) = policy.admit(SpawnSite::LocalSidecar) {
            return Err(InferenceBackendError::local_transport(f.to_string()));
        }
        let mut cmd = Command::new(&self.command);
        cmd.args(&self.args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| InferenceBackendError::local_transport(format!("spawn: {e}")))?;
        let stdout = match child.stdout.take() {
            Some(s) => s,
            None => {
                let pid = child.id();
                let _keep = SupervisedChild {
                    child: Mutex::new(Some(child)),
                    pid,
                    dead: std::sync::atomic::AtomicBool::new(false),
                };
                return Err(InferenceBackendError::local_transport("no stdout"));
            }
        };
        // Own the Child before the handshake so any later Err kills it.
        let pid = child.id();
        let keep = SupervisedChild {
            child: Mutex::new(Some(child)),
            pid,
            dead: std::sync::atomic::AtomicBool::new(false),
        };
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = Vec::new();
            let r = (|| {
                loop {
                    let mut b = [0u8; 1];
                    match reader.read(&mut b) {
                        Ok(0) => break,
                        Ok(_) => {
                            if b[0] == b'\n' {
                                break;
                            }
                            if line.len() >= 64 {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "PORT line too long",
                                ));
                            }
                            line.push(b[0]);
                        }
                        Err(e) => return Err(e),
                    }
                }
                String::from_utf8(line)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
            })();
            let _ = tx.send(r);
            // Keep the pipe open so a chatty sidecar is not killed by SIGPIPE.
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        let line = match rx.recv_timeout(PORT_HANDOFF_TIMEOUT) {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => {
                return Err(InferenceBackendError::local_transport(format!(
                    "read PORT: {e}"
                )));
            }
            Err(_) => {
                // Do not try_wait here: reaping the leader then Drop-killpg
                // races PID/PGID reuse. SupervisedChild Drop still owns the
                // child and killpg's the live group.
                return Err(InferenceBackendError::local_transport(
                    "PORT hand-off timed out",
                ));
            }
        };
        let port: u16 = line
            .trim()
            .strip_prefix("PORT=")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                InferenceBackendError::local_transport(format!("expected PORT=<n>, got {line:?}"))
            })?;
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        Ok((
            SidecarHandoff {
                pid,
                loopback: addr,
            },
            keep,
        ))
    }
}

#[async_trait]
impl SidecarSupervisor for ProcessSupervisor {
    async fn handoff(&self, _provider_id: &str) -> Result<SidecarHandoff, InferenceBackendError> {
        // Production composition calls `spawn()` once and injects
        // `StaticHandoffSupervisor` so the `SupervisedChild` has a Drop owner.
        // Calling this trait method would otherwise orphan the child.
        Err(InferenceBackendError::local_transport(
            "ProcessSupervisor::handoff is not a production path; spawn() then OwnedHandoffSupervisor",
        ))
    }
}

pub struct SidecarClient {
    pub policy: Arc<dyn LocalInferenceTransportPolicy>,
    pub supervisor: Arc<dyn SidecarSupervisor>,
    pub provider_id: String,
    pub embedding_model: Option<String>,
}

fn oai_chat_body(req: &InferenceChatRequest) -> Value {
    let messages: Vec<Value> = req
        .messages
        .iter()
        .map(|m| {
            if m.role == "user" {
                if let Some((note, frames)) = decode_vision_frame_message(&m.content) {
                    let mut parts: Vec<Value> = Vec::with_capacity(frames.len() + 1);
                    if !note.is_empty() {
                        parts.push(json!({ "type": "text", "text": note }));
                    }
                    for f in frames {
                        parts.push(json!({
                            "type": "image_url",
                            "image_url": {
                                "url": format!("data:{};base64,{}", f.mime, f.data_base64),
                            }
                        }));
                    }
                    return json!({
                        "role": "user",
                        "content": parts,
                    });
                }
            }
            if m.role == "tool" {
                let mut obj = json!({
                    "role": "tool",
                    "content": m.content,
                });
                if let Some(id) = &m.tool_call_id {
                    obj["tool_call_id"] = json!(id);
                }
                obj
            } else if m.role == "assistant" && !m.tool_calls.is_empty() {
                json!({
                    "role": "assistant",
                    "content": m.content,
                    "tool_calls": m.tool_calls.iter().map(|c| json!({
                        "id": c.id,
                        "type": "function",
                        "function": {
                            "name": c.name,
                            "arguments": c.arguments,
                        }
                    })).collect::<Vec<_>>(),
                })
            } else {
                json!({"role": m.role, "content": m.content})
            }
        })
        .collect();
    let mut body = json!({
        "model": req.model,
        "messages": messages,
    });
    if let Some(t) = req.temperature {
        body["temperature"] = json!(t);
    }
    if let Some(m) = req.max_tokens {
        body["max_tokens"] = json!(m);
    }
    if let Some(stop) = &req.stop_sequences {
        body["stop"] = json!(stop);
    }
    if let Some(tools) = &req.tools {
        body["tools"] = json!(tools
            .iter()
            .map(|t| json!({
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                }
            }))
            .collect::<Vec<_>>());
    }
    // The entry's reasoning setting, top-level as OpenAI-compatible servers take it.
    if let Some(effort) = &req.reasoning_effort {
        body["reasoning_effort"] = json!(effort);
    }
    body
}

fn status_class(status: u16) -> InferenceStreamClass {
    match status {
        200..=299 => InferenceStreamClass::Success,
        401 | 403 => InferenceStreamClass::Auth,
        404 => InferenceStreamClass::NotFound,
        429 => InferenceStreamClass::RateLimited,
        500..=599 => InferenceStreamClass::Provider5xx,
        _ => InferenceStreamClass::Unexpected,
    }
}

fn map_parse(err: LlmError) -> InferenceBackendError {
    match err {
        LlmError::ModelNotAvailable(s) => InferenceBackendError::ModelNotAvailable(s),
        LlmError::RateLimited(s) => InferenceBackendError::RateLimited(s),
        LlmError::ContextTooLong(s) => InferenceBackendError::ContextTooLong(s),
        LlmError::ProviderError(s) => InferenceBackendError::Provider(s),
        other => InferenceBackendError::Provider(other.to_string()),
    }
}

struct ClientStream {
    body: Box<dyn advance_shared_types::inference::LocalBodyStream>,
    splitter: FrameSplitter,
    adapter: OpenAiAdapter,
    cancel: Arc<AtomicBool>,
    pending: Vec<InferenceTextDelta>,
    saw_terminal: bool,
}

#[async_trait]
impl InferenceStream for ClientStream {
    async fn next_chunk(&mut self) -> Option<Result<InferenceTextDelta, InferenceBackendError>> {
        if !self.pending.is_empty() {
            return Some(Ok(self.pending.remove(0)));
        }
        if self.saw_terminal {
            return None;
        }
        loop {
            let raw = match self.body.next_chunk().await {
                None => {
                    if self.saw_terminal {
                        return None;
                    }
                    return Some(Err(InferenceBackendError::local_transport(
                        "stream eof before terminal",
                    )));
                }
                Some(Err(e)) => return Some(Err(e.into())),
                Some(Ok(b)) => b,
            };
            let frames = match self.splitter.push(&raw) {
                Ok(f) => f,
                Err(e) => return Some(Err(map_parse(e))),
            };
            for frame in frames {
                let ev = match self.adapter.parse_sse_frame(&frame) {
                    Ok(e) => e,
                    Err(e) => return Some(Err(map_parse(e))),
                };
                if ev.terminal {
                    self.saw_terminal = true;
                    self.pending.push(InferenceTextDelta {
                        text: String::new(),
                        usage: None,
                        terminal: true,
                        finish_reason: ev.finish_reason,
                        tool_call_deltas: None,
                    });
                    continue;
                }
                let usage = ev.usage.map(|u| NormalizedUsage {
                    input_tokens: u.input_tokens.unwrap_or(0),
                    output_tokens: u.output_tokens.unwrap_or(0),
                    cached_tokens: 0,
                });
                let tool_call_deltas = ev.tool_call_deltas.map(|ds| {
                    ds.into_iter()
                        .map(|d| InferenceToolCallDelta {
                            index: d.index,
                            id: d.id,
                            name: d.name,
                            arguments: d.arguments,
                        })
                        .collect::<Vec<_>>()
                });
                if ev.delta.is_none()
                    && usage.is_none()
                    && ev.finish_reason.is_none()
                    && tool_call_deltas.is_none()
                {
                    continue;
                }
                self.pending.push(InferenceTextDelta {
                    text: ev.delta.unwrap_or_default(),
                    usage,
                    terminal: false,
                    finish_reason: ev.finish_reason,
                    tool_call_deltas,
                });
            }
            if !self.pending.is_empty() {
                return Some(Ok(self.pending.remove(0)));
            }
        }
    }

    fn cancel(&mut self) {
        self.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
        self.body.cancel();
    }
}

impl Drop for ClientStream {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[async_trait]
impl InferenceBackendPort for SidecarClient {
    async fn chat(
        &self,
        req: InferenceChatRequest,
    ) -> Result<InferenceChatResponse, InferenceBackendError> {
        let handoff = self.supervisor.handoff(&self.provider_id).await?;
        let had_vision = has_vision_frame_messages(&req.messages);
        let body = serde_json::to_vec(&oai_chat_body(&req))
            .map_err(|e| InferenceBackendError::local_transport(format!("serialize: {e}")))?;
        let http = LocalHttpRequest {
            path: "/v1/chat/completions".into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
            deadline: req.deadline,
            cancel: req.cancel.clone(),
        };
        let mut resp = self.policy.execute(&handoff, http).await?;
        if had_vision && matches!(resp.status, 400 | 422 | 500) {
            let stripped = strip_vision_frame_messages(&req);
            let retry_body = serde_json::to_vec(&oai_chat_body(&stripped))
                .map_err(|e| InferenceBackendError::local_transport(format!("serialize: {e}")))?;
            let retry_http = LocalHttpRequest {
                path: "/v1/chat/completions".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: retry_body,
                deadline: stripped.deadline,
                cancel: stripped.cancel,
            };
            resp = self.policy.execute(&handoff, retry_http).await?;
        }
        let outcome = OpenAiAdapter
            .parse_chat_response(resp.status, &resp.body)
            .map_err(map_parse)?;
        Ok(InferenceChatResponse {
            text: outcome.text,
            model: outcome.model,
            input_tokens: outcome.input_tokens,
            output_tokens: outcome.output_tokens,
            finish_reason: outcome.finish_reason,
            tool_calls: outcome
                .tool_calls
                .into_iter()
                .map(|c| InferenceToolCall {
                    id: c.id,
                    name: c.name,
                    arguments: c.arguments,
                })
                .collect(),
        })
    }

    async fn embed(
        &self,
        req: InferenceEmbedRequest,
    ) -> Result<InferenceEmbedResponse, InferenceBackendError> {
        let model = if req.model.is_empty() {
            self.embedding_model.clone().ok_or_else(|| {
                InferenceBackendError::ModelNotAvailable("no embedding_model".into())
            })?
        } else {
            req.model.clone()
        };
        let handoff = self.supervisor.handoff(&self.provider_id).await?;
        let body = serde_json::to_vec(&json!({"model": model, "input": req.text}))
            .map_err(|e| InferenceBackendError::local_transport(format!("serialize: {e}")))?;
        let http = LocalHttpRequest {
            path: "/v1/embeddings".into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
            deadline: req.deadline,
            cancel: req.cancel,
        };
        let resp = self.policy.execute(&handoff, http).await?;
        let vector = OpenAiAdapter
            .parse_embed_response(resp.status, &resp.body)
            .map_err(map_parse)?;
        Ok(InferenceEmbedResponse { vector, model })
    }

    async fn start_stream(
        &self,
        req: InferenceChatRequest,
    ) -> Result<(InferenceStreamHead, Box<dyn InferenceStream>), InferenceBackendError> {
        let handoff = self.supervisor.handoff(&self.provider_id).await?;
        let had_vision = has_vision_frame_messages(&req.messages);
        let mut body_v = oai_chat_body(&req);
        body_v["stream"] = json!(true);
        body_v["stream_options"] = json!({ "include_usage": true });
        let body = serde_json::to_vec(&body_v)
            .map_err(|e| InferenceBackendError::local_transport(format!("serialize: {e}")))?;
        let cancel = req.cancel.clone();
        let http = LocalHttpRequest {
            path: "/v1/chat/completions".into(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Accept".into(), "text/event-stream".into()),
            ],
            body,
            deadline: req.deadline,
            cancel: req.cancel.clone(),
        };
        let (mut head, mut body) = self.policy.execute_streaming(&handoff, http).await?;
        if had_vision && matches!(head.status, 400 | 422 | 500) {
            drop(body);
            let stripped = strip_vision_frame_messages(&req);
            let mut retry_v = oai_chat_body(&stripped);
            retry_v["stream"] = json!(true);
            retry_v["stream_options"] = json!({ "include_usage": true });
            let retry_bytes = serde_json::to_vec(&retry_v)
                .map_err(|e| InferenceBackendError::local_transport(format!("serialize: {e}")))?;
            let retry_http = LocalHttpRequest {
                path: "/v1/chat/completions".into(),
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("Accept".into(), "text/event-stream".into()),
                ],
                body: retry_bytes,
                deadline: stripped.deadline,
                cancel: stripped.cancel,
            };
            let retried = self.policy.execute_streaming(&handoff, retry_http).await?;
            head = retried.0;
            body = retried.1;
        }
        let class = status_class(head.status);
        let stream: Box<dyn InferenceStream> = Box::new(ClientStream {
            body,
            splitter: FrameSplitter::new(),
            adapter: OpenAiAdapter,
            cancel,
            pending: Vec::new(),
            saw_terminal: false,
        });
        Ok((
            InferenceStreamHead {
                class,
                snapshot_only: false,
            },
            stream,
        ))
    }

    fn is_wired(&self) -> bool {
        true
    }
}

/// In-process OAI stub for T128/T132 (not the fixture binary).
pub async fn spawn_inprocess_fixture(
    block_pattern: bool,
) -> Result<(SidecarHandoff, tokio::task::JoinHandle<()>), std::io::Error> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let _ = sock.read(&mut buf).await;
            let req = String::from_utf8_lossy(&buf);
            let is_embed = req.contains("/v1/embeddings");
            let is_stream = req.contains("\"stream\":true") || req.contains("\"stream\": true");
            let body = if is_embed {
                br#"{"data":[{"embedding":[0.1,0.2]}],"model":"nomic-embed"}"#.to_vec()
            } else if is_stream {
                let content = if block_pattern {
                    format!("sk-ant-api{}", "A".repeat(95))
                } else {
                    "pong".to_string()
                };
                format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{content}\"}}}}]}}\n\n\
                     data: {{\"usage\":{{\"prompt_tokens\":1,\"completion_tokens\":1}}}}\n\n\
                     data: [DONE]\n\n"
                )
                .into_bytes()
            } else {
                br#"{"choices":[{"message":{"content":"pong"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1},"model":"llama"}"#.to_vec()
            };
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                if is_stream { "text/event-stream" } else { "application/json" },
                body.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });
    Ok((
        SidecarHandoff {
            pid: 0,
            loopback: addr,
        },
        handle,
    ))
}

// Silence unused import if Write is only for docs.
#[allow(dead_code)]
fn _write_unused(w: &mut dyn Write) {
    let _ = w;
}

#[cfg(test)]
mod spawn_tests {
    use super::*;
    use advance_shared_types::inference::{InferenceMessage, InferenceTool};
    use std::time::Instant;

    #[test]
    fn spawn_non_port_handshake_is_err() {
        let sup = ProcessSupervisor {
            command: "/bin/echo".into(),
            args: vec!["nope".into()],
        };
        assert!(sup.spawn().is_err());
    }

    #[test]
    fn spawn_relative_command_is_err() {
        let sup = ProcessSupervisor {
            command: "echo".into(),
            args: vec!["nope".into()],
        };
        match sup.spawn() {
            Err(err) => assert!(err.to_string().contains("absolute path"), "got {err}"),
            Ok(_) => panic!("relative command must fail"),
        }
    }

    #[test]
    fn t129_native_tools_serialized_in_sidecar_body() {
        let req = InferenceChatRequest {
            provider_id: "local".into(),
            model: "llama".into(),
            messages: vec![InferenceMessage::text("user", "hi")],
            temperature: None,
            max_tokens: None,
            stop_sequences: None,
            tools: Some(vec![InferenceTool {
                name: "search".into(),
                description: "d".into(),
                parameters: serde_json::json!({"type": "object"}),
            }]),
            output_schema: None,
            reasoning_effort: None,
            deadline: Instant::now() + Duration::from_secs(1),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let body = oai_chat_body(&req);
        assert!(body["tools"].is_array(), "{body}");
        assert_eq!(body["tools"][0]["function"]["name"], "search");
    }

    /// A local entry's reasoning setting reaches its OpenAI-compatible sidecar top-level, and
    /// an entry without one sends the body it always sent.
    #[test]
    fn local_sidecar_body_carries_the_reasoning_effort_only_when_set() {
        let mut req = InferenceChatRequest {
            provider_id: "local".into(),
            model: "llama".into(),
            messages: vec![InferenceMessage::text("user", "ping")],
            temperature: None,
            max_tokens: Some(16),
            stop_sequences: None,
            tools: None,
            output_schema: None,
            reasoning_effort: None,
            deadline: Instant::now() + Duration::from_secs(1),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        assert_eq!(
            serde_json::to_string(&oai_chat_body(&req)).unwrap(),
            r#"{"max_tokens":16,"messages":[{"content":"ping","role":"user"}],"model":"llama"}"#
        );
        req.reasoning_effort = Some("low".into());
        assert_eq!(
            serde_json::to_string(&oai_chat_body(&req)).unwrap(),
            r#"{"max_tokens":16,"messages":[{"content":"ping","role":"user"}],"model":"llama","reasoning_effort":"low"}"#
        );
    }

    #[cfg(unix)]
    #[test]
    fn applying_a_local_sidecar_starts_it_and_a_repeat_keeps_the_process() {
        let backends = Arc::new(RwLock::new(InferenceBackendRegistry::new()));
        let table = SidecarTable::new(Arc::clone(&backends));
        let args = vec!["-c".into(), "echo PORT=9; exec sleep 30".into()];
        table
            .apply("local-a", "/bin/bash", &args, None, ProcessPolicy::Allow)
            .expect("first start");
        let pid = table.children()[0].pid();
        assert!(backends.read().unwrap().get("local-a").is_some());
        table
            .apply(
                "local-a",
                "/bin/bash",
                &args,
                Some("embed"),
                ProcessPolicy::Allow,
            )
            .expect("same spec");
        assert_eq!(table.children().len(), 1);
        assert_eq!(
            table.children()[0].pid(),
            pid,
            "same spec must not spawn again"
        );

        let changed = vec!["-c".into(), "echo PORT=9; exec sleep 31".into()];
        table
            .apply("local-a", "/bin/bash", &changed, None, ProcessPolicy::Allow)
            .expect("changed spec");
        assert_eq!(table.children().len(), 1);
        assert_ne!(
            table.children()[0].pid(),
            pid,
            "a new spec replaces the process"
        );

        table.release("local-a");
        assert!(table.children().is_empty());
        assert!(backends.read().unwrap().get("local-a").is_none());
    }
}

#[cfg(all(test, unix))]
mod module_001_ac32_tests {
    use super::*;
    use crate::test_marker::Marker;
    use advance_shared_types::process_policy::{spawn_counter, ProcessPolicy, SpawnSite};

    #[test]
    fn module_001_ac32_sidecar_spawn_refused_under_forbid() {
        let marker = Marker::new();
        let before = spawn_counter::snapshot();
        let sup = ProcessSupervisor {
            command: marker.script().display().to_string(),
            args: vec![],
        };
        let err = match sup.spawn_with_policy(ProcessPolicy::Forbid) {
            Err(e) => e,
            Ok(_) => panic!("forbid"),
        };
        match err {
            InferenceBackendError::LocalTransport(s) => {
                assert!(s.starts_with("process_forbidden:"), "{s}");
            }
            other => panic!("{other:?}"),
        }
        assert!(!marker.ran());
        let rel = ProcessSupervisor {
            command: "sidecar".into(),
            args: vec![],
        };
        let err = match rel.spawn_with_policy(ProcessPolicy::Forbid) {
            Err(e) => e,
            Ok(_) => panic!("relative"),
        };
        match err {
            InferenceBackendError::LocalTransport(s) => {
                assert!(s.starts_with("process_forbidden:"), "{s}");
            }
            other => panic!("{other:?}"),
        }
        let delta = spawn_counter::snapshot().since(&before);
        assert_eq!(delta.refused(SpawnSite::LocalSidecar), 2);
    }
}
