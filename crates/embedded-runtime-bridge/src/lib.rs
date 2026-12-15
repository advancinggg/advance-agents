//! CONTRACT-210 `EmbeddedRuntimeBridge` — born-OSS embed/supervise surface.
//!
//! Native shells and third parties compose the **same** M001 runtime core
//! (`RuntimeHostBuilder` + `RuntimeLock` + real `GrantCheck`) without a
//! product-private Wasmtime host.

// FFI module requires `unsafe` for the documented C ABI; all other modules stay safe.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod config;
pub(crate) mod embed;
pub mod error;
#[allow(unsafe_code)]
pub mod ffi;
pub mod options;

// Re-export safe C ABI version for tests without needing unsafe in callers.
pub use ffi::advance_bridge_abi_version;
pub(crate) mod handle;
pub(crate) mod lock_status;
pub(crate) mod noop_bus;
pub(crate) mod profile;
pub(crate) mod registry;
pub(crate) mod runtime_rt;
pub(crate) mod supervise;
pub mod types;
pub(crate) mod v2;
pub(crate) mod workspace;

pub use advance_runtime_compose::{
    AgentControlAction, ClientAgentActivityState, ClientAgentControlResult, ClientApiCheck,
    ComposeExtension, ComposeLog, ComposedRuntime, HostPlatform, MasterKeyInput, NullComposeLog,
    ProcessPolicy, TurnCancelPort, WasmEngine, Zeroizing,
};
pub use config::BridgeConfig;
pub use error::BridgeError;
pub use handle::BridgeHandle;
/// Canonical alias for native shells (`CONTRACT-210` / `CONTRACT-259`).
pub type EmbeddedRuntimeHandle = BridgeHandle;
pub use options::{BridgeClientApi, BridgeOptions};
pub use types::{
    BridgeHealth, BridgeHealthV2, BridgeLifecycleInput, BridgePlatform, CompositionMode,
    CompositionProfile, EmbeddedRuntimeBridge, EngineMode, HostBackend, LockExclusivity,
    PlatformLifecycleState, RuntimeHostProfileView, StorageProfile, SuperviseReadiness,
    ADVANCE_BRIDGE_ABI_VERSION, HEALTH_SCHEMA_VERSION, HEALTH_SCHEMA_VERSION_V2,
};

use std::path::Path;
use std::sync::Arc;

use crate::types::CompositionMode as CM;

/// Default implementation of [`EmbeddedRuntimeBridge`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultEmbeddedRuntimeBridge;

impl EmbeddedRuntimeBridge for DefaultEmbeddedRuntimeBridge {
    fn start(
        &self,
        workspace_root: &Path,
        config: BridgeConfig,
    ) -> Result<BridgeHandle, BridgeError> {
        start(workspace_root, config)
    }

    fn stop(&self, handle: BridgeHandle) -> Result<(), BridgeError> {
        stop(handle)
    }

    fn health(&self, handle: &BridgeHandle) -> Result<BridgeHealth, BridgeError> {
        health(handle)
    }

    fn on_lifecycle(
        &self,
        handle: &BridgeHandle,
        input: BridgeLifecycleInput,
    ) -> Result<(), BridgeError> {
        on_lifecycle(handle, input)
    }
}

/// Sync start. Returns NestedRuntime if already inside Tokio (use [`start_async`]).
pub fn start(
    workspace_root: impl AsRef<Path>,
    config: BridgeConfig,
) -> Result<BridgeHandle, BridgeError> {
    if runtime_rt::in_tokio() {
        return Err(BridgeError::NestedRuntime);
    }
    let root = workspace_root.as_ref().to_path_buf();
    runtime_rt::block_on_global(async move { start_async(&root, config).await })
}

/// Async start — always drives embed/supervise work on GLOBAL_RT.
pub async fn start_async(
    workspace_root: &Path,
    config: BridgeConfig,
) -> Result<BridgeHandle, BridgeError> {
    let root = workspace_root.to_path_buf();
    let cfg = config;
    // Hop to GLOBAL_RT so host background tasks / child stay affine there.
    // Tokio 1.48 JoinHandle drop detaches (does not abort). Abort explicitly
    // if the caller cancels so SpawnGuard / Reservation run.
    let task = runtime_rt::global_rt().spawn(async move {
        match cfg.composition_mode {
            CM::Embed => embed::start_embed(&root, cfg).await,
            CM::Supervise => supervise::start_supervise(&root, cfg).await,
        }
    });
    let abort = task.abort_handle();
    struct AbortOnCancel(tokio::task::AbortHandle);
    impl Drop for AbortOnCancel {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let cancel = AbortOnCancel(abort);
    let result = task
        .await
        .map_err(|e| BridgeError::Internal(format!("join: {e}")))?;
    std::mem::forget(cancel);
    result
}

/// Stop handle (idempotent reap).
pub fn stop(handle: BridgeHandle) -> Result<(), BridgeError> {
    handle.stop()
}

/// Health snapshot.
pub fn health(handle: &BridgeHandle) -> Result<BridgeHealth, BridgeError> {
    handle.health()
}

/// Lifecycle update.
pub fn on_lifecycle(handle: &BridgeHandle, input: BridgeLifecycleInput) -> Result<(), BridgeError> {
    handle.on_lifecycle(input)
}

/// Async health (same as sync; provided for API symmetry).
pub async fn health_async(handle: &BridgeHandle) -> Result<BridgeHealth, BridgeError> {
    handle.health()
}

/// Async stop — hops to GLOBAL_RT so child wait stays runtime-affine.
pub async fn stop_async(handle: BridgeHandle) -> Result<(), BridgeError> {
    runtime_rt::global_rt()
        .spawn(async move { handle.stop_async_inner().await })
        .await
        .map_err(|e| BridgeError::Internal(format!("join: {e}")))?
}

/// CONTRACT-210 v2 Rust entry: compose `workspace` per `options` with `extensions` on the bridge's
/// global runtime. Sync; inside a Tokio runtime it answers `BridgeError::NestedRuntime` (11) — use
/// [`start_with_extensions_async`].
pub fn start_with_extensions(
    workspace: impl AsRef<Path>,
    options: BridgeOptions,
    extensions: Vec<Arc<dyn ComposeExtension>>,
) -> Result<BridgeHandle, BridgeError> {
    if runtime_rt::in_tokio() {
        return Err(BridgeError::NestedRuntime);
    }
    let root = workspace.as_ref().to_path_buf();
    runtime_rt::block_on_global(async move {
        start_with_extensions_async(&root, options, extensions).await
    })
}

/// Async variant: always composes on the global runtime, callable from any runtime. If the caller
/// drops this future, the composition still finishes and is then shut down (no task outlives it):
/// a handle the future never returned is stopped with the async stop on the global runtime,
/// whether the future was dropped before the start finished or after the start handed the handle
/// over and before the future took it. Dropping the future never runs a stop on the caller's
/// thread.
pub async fn start_with_extensions_async(
    workspace: &Path,
    options: BridgeOptions,
    extensions: Vec<Arc<dyn ComposeExtension>>,
) -> Result<BridgeHandle, BridgeError> {
    let root = workspace.to_path_buf();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = runtime_rt::global_rt().spawn(async move {
        let started = v2::start(root, options, extensions)
            .await
            .map(|handle| Handoff(Some(handle)));
        // Nobody waits any more: `send` hands the value back and the handoff's drop stops it.
        let _ = tx.send(started);
    });
    match rx.await {
        Ok(started) => started.and_then(Handoff::take),
        Err(_) => Err(BridgeError::Internal(match task.await {
            Err(e) => format!("join: {e}"),
            Ok(()) => "join: the start task ended without a result".into(),
        })),
    }
}

/// A started handle on its way from the start task to the caller of
/// [`start_with_extensions_async`]. Until [`Handoff::take`] claims it, dropping it stops the
/// composition with the async stop, spawned on the global runtime. The handle's own `Drop` would
/// instead block the dropping thread until the shutdown finishes, and the start future may be
/// dropped on any thread (a worker of the global runtime included) after the start task sent the
/// handle and before the future took it out of the channel.
struct Handoff(Option<BridgeHandle>);

impl Handoff {
    fn take(mut self) -> Result<BridgeHandle, BridgeError> {
        self.0
            .take()
            .ok_or_else(|| BridgeError::Internal("the started handle was already taken".into()))
    }
}

impl Drop for Handoff {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            drop(runtime_rt::global_rt().spawn(async move {
                let _ = handle.stop_async_inner().await;
            }));
        }
    }
}

pub fn client_api_base(handle: &BridgeHandle) -> Result<String, BridgeError> {
    handle.client_api_base()
}

pub fn client_api_session(handle: &BridgeHandle) -> Result<Zeroizing<String>, BridgeError> {
    handle.client_api_session()
}

pub fn health_v2(handle: &BridgeHandle) -> Result<BridgeHealthV2, BridgeError> {
    handle.health_v2()
}

/// As `on_lifecycle`, but awaits the Foreground re-verification instead of blocking.
pub async fn on_lifecycle_async(
    handle: &BridgeHandle,
    input: BridgeLifecycleInput,
) -> Result<(), BridgeError> {
    handle.on_lifecycle_async(input).await
}

/// Abort the active turn for `agent_id` on a running v2 `full` composed handle (`CONTRACT-259`).
pub fn cancel_turn(
    handle: &BridgeHandle,
    agent_id: &str,
    expected_turn_id: Option<&str>,
    reason: Option<&str>,
) -> Result<Option<String>, BridgeError> {
    handle.cancel_turn(agent_id, expected_turn_id, reason)
}

/// Perform live agent control (`Stop`, `Pause`, `Resume`) on `agent_id` (`CONTRACT-259`).
pub fn control_agent(
    handle: &BridgeHandle,
    agent_id: &str,
    action: AgentControlAction,
    reason: Option<&str>,
) -> Result<ClientAgentControlResult, BridgeError> {
    handle.control_agent(agent_id, action, reason)
}
