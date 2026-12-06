//! Where the composition's lines go.
//!
//! The composition never writes to stdout or stderr itself: every line it emits —
//! the readiness line, status lines, warnings, and the diagnostics of the tasks
//! and objects it starts — is handed to a [`ComposeLog`]. The `advance` binary's
//! sink writes each line to the stream named by [`ComposeLogLine::stream`], so its
//! output is exactly what `advance start` printed before; an embedder may route
//! the lines anywhere, or drop them with [`NullComposeLog`].

/// The stream a line belongs to when it is printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogStream {
    Stdout,
    Stderr,
}

/// One line the composition emits (no trailing newline).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposeLogLine {
    /// Where `advance start` prints the line.
    pub stream: LogStream,
    /// Stable machine key, one of [`log_keys::ALL`].
    pub key: &'static str,
    /// The exact text `advance start` prints.
    pub text: String,
}

/// Receives every line the composition emits.
pub trait ComposeLog: Send + Sync + 'static {
    /// Every line except the readiness line. Infallible: a sink that cannot write
    /// drops the line.
    fn line(&self, line: &ComposeLogLine);

    /// The readiness line `advance: runtime ready (workspace="…")` (stdout, key
    /// [`log_keys::READY`]). An `Err` stops the composition at that point.
    fn ready(&self, line: &ComposeLogLine) -> std::io::Result<()>;
}

/// Discards every line. Never prints.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullComposeLog;

impl ComposeLog for NullComposeLog {
    fn line(&self, _line: &ComposeLogLine) {}

    fn ready(&self, _line: &ComposeLogLine) -> std::io::Result<()> {
        Ok(())
    }
}

/// The stable key of every line the composition emits.
pub mod log_keys {
    // The daemon composition.
    /// stdout: `advance: runtime ready (workspace="…")`.
    pub const READY: &str = "start.ready";
    /// stdout: channels are configured, so the `POST /msg` listener is not started.
    pub const CHANNELS_POST_MSG_DISABLED: &str = "start.channels_post_msg_disabled";
    /// stderr: the auto-mode scheduler tick loop did not start.
    pub const AUTO_TICK_FAILED: &str = "start.auto_tick_failed";
    /// stdout: the auto-mode scheduler tick loop is running.
    pub const AUTO_TICK_RUNNING: &str = "start.auto_tick_running";
    /// stdout: continuous component reconciliation is wired.
    pub const RECONCILIATION_WIRED: &str = "start.reconciliation_wired";
    /// stderr: the readiness walk did not run.
    pub const READINESS_WALK_FAILED: &str = "start.readiness_walk_failed";
    /// stderr: the readiness walk is skipped (the component registry did not open).
    pub const READINESS_WALK_SKIPPED: &str = "start.readiness_walk_skipped";
    /// stderr: the readiness walk is skipped (the component registry open timed out).
    pub const READINESS_WALK_TIMEOUT: &str = "start.readiness_walk_timeout";
    /// stdout: `advance: shutting down`.
    pub const SHUTTING_DOWN: &str = "start.shutting_down";
    /// stdout: the deployed agent component is loaded and its loop serves messages.
    pub const AGENT_LOOP_WIRED: &str = "start.agent_loop_wired";
    /// stdout: an extension registered a UI driver (browser or screen).
    pub const UI_DRIVER_REGISTERED: &str = "start.ui_driver";
    /// stdout: the `browser__*` / `screen__*` callables are registered for the declared surfaces.
    pub const UI_CALLABLES: &str = "start.ui_callables";
    /// stdout: a lineage CREATE_DRIVER was replaced with the current default driver.
    pub const DRIVER_UPGRADED: &str = "start.driver_upgraded";
    /// stderr: replacing a lineage CREATE_DRIVER failed; the existing file was kept.
    pub const DRIVER_UPGRADE_FAILED: &str = "start.driver_upgrade_failed";
    /// stdout: the `POST /msg` listener address.
    pub const MSG_LISTENER: &str = "start.msg_listener";
    /// stderr: the `POST /msg` listener stopped with an error.
    pub const MSG_LISTENER_STOPPED: &str = "start.msg_listener_stopped";
    /// stderr: the durable memory index did not open; the in-memory index is used.
    pub const MEMORY_INDEX_FALLBACK: &str = "start.memory_index_fallback";

    // Channels.
    /// stdout: the channel `/hooks` listener address.
    pub const HOOKS_LISTENER: &str = "channels.hooks_listener";
    /// stderr: the channel `/hooks` listener stopped with an error.
    pub const HOOKS_LISTENER_STOPPED: &str = "channels.hooks_listener_stopped";
    /// stderr: the channel pump rejected an event with an invalid adapter identity.
    pub const PUMP_INVALID_IDENTITY: &str = "channels.pump_invalid_identity";
    /// stderr: the channel pump dropped an event (mailbox publish failed).
    pub const PUMP_DROPPED: &str = "channels.pump_dropped";

    // Agent loops and their observers.
    /// stderr: a crash cascade failed (swallowed).
    pub const CRASH_CASCADE_FAILED: &str = "crash_cascade.handle_crash_failed";
    /// stderr: the auto-tick pending-cancel queue is at its cap.
    pub const AUTO_TICK_PENDING_CANCEL_CAP: &str = "auto_tick.pending_cancel_cap";
    /// stderr: an auto-tick cancel failed.
    pub const AUTO_TICK_CANCEL_FAILED: &str = "auto_tick.cancel_failed";
    /// stderr: an auto-tick settle failed.
    pub const AUTO_TICK_SETTLE_FAILED: &str = "auto_tick.settle_failed";
    /// stderr: recording a completed round failed.
    pub const COMPLETE_ROUND_FAILED: &str = "agent_loop.complete_round_failed";
    /// stderr: after a contained extension host-function panic trapped a turn, the
    /// agent's fresh instance could not be started (its turns keep failing).
    pub const FRESH_INSTANCE_FAILED: &str = "agent_loop.fresh_instance_failed";
    /// stderr: a child gets no `fs` grant (the parent's grant is path-restricted).
    pub const PERCHILD_NO_FS_GRANT: &str = "perchild.no_fs_grant";
    /// stderr: a child gets no grant for a capability.
    pub const PERCHILD_NO_GRANT: &str = "perchild.no_grant";
    /// stderr: a child is not served (the runtime is not bound).
    pub const PERCHILD_UNBOUND: &str = "perchild.unbound";
    /// stderr: a child is not served (no driver).
    pub const PERCHILD_NO_DRIVER: &str = "perchild.no_driver";
    /// stderr: a child is not served (its driver did not resolve).
    pub const PERCHILD_DRIVER_RESOLVE_FAILED: &str = "perchild.driver_resolve_failed";
    /// stderr: a child is not served (its driver did not load).
    pub const PERCHILD_LOAD_FAILED: &str = "perchild.load_failed";
    /// stderr: a child is not served (invalid component id).
    pub const PERCHILD_INVALID_COMPONENT_ID: &str = "perchild.invalid_component_id";
    /// stderr: a child is not served (its id collides with an existing agent).
    pub const PERCHILD_COLON_COLLISION: &str = "perchild.colon_collision";
    /// stderr: the memory-index rows of a terminated child were not removed.
    pub const PERCHILD_FORGET_FAILED: &str = "perchild.forget_failed";
    /// stdout: the knowledge entries of a terminated child were handed over to its heir, with
    /// what the heir holds since.
    pub const PERCHILD_HANDOVER: &str = "perchild.handover";
    /// stderr: the knowledge entries of a terminated child were not handed over to its heir.
    pub const PERCHILD_HANDOVER_FAILED: &str = "perchild.handover_failed";
    /// stderr: a child is not served (terminated, or its id taken by another child, before
    /// its serve began).
    pub const PERCHILD_STALE_SERVE: &str = "perchild.stale_serve";
    /// stderr: an L6 run did not end within the shutdown bound.
    pub const L6_STOP_SLOW: &str = "consolidation.stop_slow";
    /// stderr: an MCP server file or secret-ref could not serve.
    pub const MCP_WARN: &str = "mcp.warn";
    /// stderr: listing tools of an MCP server failed during warm-up.
    pub const MCP_LISTING_FAILED: &str = "mcp.listing_failed";
    /// stderr: a pack-origin MCP server file was removed because its pack is not installed.
    pub const MCP_STALE_FILE_REMOVED: &str = "mcp.stale_file_removed";
    /// stderr: an agent's MCP tools do not all fit what one read of its tools shows.
    pub const MCP_TOOLS_NOT_SHOWN: &str = "mcp.tools_not_shown";
    /// stderr: a turn-end stream settlement panicked off the serve loop.
    pub const REAP_DEFERRED_SETTLE_PANICKED: &str = "reap.deferred_settle_panicked";
    /// stderr: a turn-end stream reap panicked.
    pub const REAP_TURN_END_PANICKED: &str = "reap.turn_end_reap_panicked";
    /// stderr: a `.meta.yaml` could not be loaded, so VLM writeback stopped.
    pub const VLM_META_LOAD_FAILED: &str = "vlm.meta_load_failed";
    /// stderr: a `.meta.yaml` entry could not be ensured for a described file.
    pub const VLM_META_ENSURE_FAILED: &str = "vlm.meta_ensure_failed";
    /// stderr: a `.meta.yaml` description update failed.
    pub const VLM_META_UPDATE_FAILED: &str = "vlm.meta_update_failed";
    /// stderr: a `.meta.yaml` write failed.
    pub const VLM_META_WRITE_FAILED: &str = "vlm.meta_write_failed";
    /// stderr: media description was skipped because the agent's own route cannot read images.
    pub const VLM_DESCRIPTION_SKIPPED: &str = "vlm.description_skipped";

    // Packs, data and the component registry.
    /// stderr: a data operation is bound to a tool that is not registered.
    pub const DATA_OP_TOOL_MISSING: &str = "data.op_tool_missing";
    /// stderr: a new pack-apply warning.
    pub const PACKS_WARN: &str = "packs.warn";
    /// stderr: the packs dir changed but its rescan failed.
    pub const PACKS_RESCAN_FAILED: &str = "packs.rescan_failed";
    /// stderr: a component registry reconciliation read failed.
    pub const WALK_REGISTRY_READ_FAILED: &str = "walk.registry_read_failed";

    // Capability wiring.
    /// stderr: the workspace git repository is not on the single `main` branch (reported,
    /// never re-pointed; commits stay disabled until an operator restores it).
    pub const GIT_REPO_NOT_MAIN: &str = "wiring.git_repo_not_main";
    /// stderr: the workspace git repository exists but cannot be opened or read.
    pub const GIT_REPO_UNREADABLE: &str = "wiring.git_repo_unreadable";
    /// stderr: the git half of a memory rollback failed.
    pub const ROLLBACK_MEMORY_GIT_FAILED: &str = "wiring.rollback_memory_git_failed";
    /// stderr: secrets were migrated into the synchronized keychain.
    pub const KEYCHAIN_MIGRATED: &str = "wiring.keychain_migrated";
    /// stderr: the memory-rollback git half is not wired (not a git repository).
    pub const ROLLBACK_MEMORY_NOT_REPO: &str = "wiring.rollback_memory_not_repo";
    /// stderr: the memory-rollback git half is not wired (rollback unavailable).
    pub const ROLLBACK_MEMORY_UNAVAILABLE: &str = "wiring.rollback_memory_unavailable";
    /// stderr: the `data` tool is not registered.
    pub const DATA_TOOL_NOT_REGISTERED: &str = "wiring.data_tool_not_registered";
    /// stderr: the Client API history / events adapters are unavailable.
    pub const CLIENT_API_HISTORY_UNAVAILABLE: &str = "wiring.client_api_history_unavailable";
    /// stderr: the pending-grant list of a home without a grant intake is unavailable (the
    /// list stays unwired).
    pub const PENDING_GRANTS_UNAVAILABLE: &str = "wiring.client_api_pending_grants_unavailable";
    /// stderr: the Client API and Web Console address.
    pub const CLIENT_API_LISTENING: &str = "wiring.client_api_listening";
    /// stderr: the Client API address under in-process-only admission.
    pub const CLIENT_API_LISTENING_IN_PROCESS: &str = "wiring.client_api_listening_in_process";
    /// stderr: the Client API is unavailable (loopback bind failed).
    pub const CLIENT_API_UNAVAILABLE: &str = "wiring.client_api_unavailable";
    /// stderr: the files core did not start; `/client/files/*` answers `module_unavailable`.
    pub const FILES_CORE_UNAVAILABLE: &str = "wiring.files_core_unavailable";
    /// stderr: the Client API listener was bound again on its previous port.
    pub const CLIENT_API_REBOUND: &str = "compose.client_api_rebound";
    /// stderr: the Client API listener moved to a new port.
    pub const CLIENT_API_MOVED: &str = "compose.client_api_moved";
    /// stderr: neither the previous port nor a new one could be bound.
    pub const CLIENT_API_REBIND_FAILED: &str = "compose.client_api_rebind_failed";

    // The ordered shutdown (each only when a bound elapses, a listener fails or a hook
    // panics).
    /// stderr: Client API requests were still running when the drain budget ran out.
    pub const COMPOSE_CLIENT_API_DRAIN_OVERRUN: &str = "compose.client_api_drain_overrun";
    /// stderr: the Client API listener had stopped with an error.
    pub const COMPOSE_CLIENT_API_SERVE_FAILED: &str = "compose.client_api_serve_failed";
    /// stderr: `POST /msg` requests were still running when the drain budget ran out.
    pub const COMPOSE_MSG_LISTENER_DRAIN_OVERRUN: &str = "compose.msg_listener_drain_overrun";
    /// stderr: `/hooks` requests were still running when the drain budget ran out.
    pub const COMPOSE_HOOKS_DRAIN_OVERRUN: &str = "compose.hooks_drain_overrun";
    /// stderr: a claimed-entry provider preflight was still running when the drain budget ran out.
    pub const COMPOSE_CLAIMED_PREFLIGHT_OVERRUN: &str = "compose.claimed_preflight_overrun";
    /// stderr: a ChatGPT token renewal is still finishing (the shutdown waits for it).
    pub const COMPOSE_SIGN_IN_OVERRUN: &str = "compose.sign_in_overrun";
    /// stderr: a thread was still running when its join budget ran out (left detached).
    pub const COMPOSE_THREAD_JOIN_OVERRUN: &str = "compose.thread_join_overrun";
    /// stderr: an extension's shutdown hook did not finish within its bound (abandoned).
    pub const EXT_SHUTDOWN_ABANDONED: &str = "ext.shutdown_abandoned";
    /// stderr: an extension's shutdown hook panicked (the shutdown continues).
    pub const EXT_SHUTDOWN_PANICKED: &str = "ext.shutdown_panicked";
    /// stderr: an extension's `on_started` returned an error (the runtime stays up).
    pub const EXT_ON_STARTED_FAILED: &str = "ext.on_started_failed";
    /// stderr: an extension's `on_started` panicked (the runtime stays up).
    pub const EXT_ON_STARTED_PANICKED: &str = "ext.on_started_panicked";
    /// stderr: a task an extension spawned panicked (the task ended).
    pub const EXT_TASK_PANICKED: &str = "ext.task_panicked";
    /// stderr: extension tasks were still running 5s after cancellation (abandoned).
    pub const EXT_TASKS_ABANDONED: &str = "ext.tasks_abandoned";
    /// stderr: an extension host function panicked (in-band, trap, or in drop).
    pub const EXT_HOST_FUNCTION_PANICKED: &str = "ext.host_function_panicked";
    /// stderr: a PanicAnswer was unusable (wrong arity, wrong type, or it panicked).
    pub const EXT_HOST_FUNCTION_ANSWER_INVALID: &str = "ext.host_function_answer_invalid";
    /// stderr: an extension native tool panicked (the call failed, or in drop).
    pub const EXT_TOOL_PANICKED: &str = "ext.tool_panicked";
    /// stderr: an extension inference port panicked (the call answered a typed error, or in drop).
    /// Std's default panic hook still prints the panic (with its payload) to stderr;
    /// this line never carries that payload.
    pub const EXT_INFERENCE_PORT_PANICKED: &str = "ext.inference_port_panicked";
    /// stderr: an extension mesh dispatch panicked (the call answered a typed error, or in drop).
    /// Std's default panic hook still prints the panic (with its payload) to stderr;
    /// this line never carries that payload.
    pub const EXT_MESH_DISPATCH_PANICKED: &str = "ext.mesh_dispatch_panicked";
    /// stderr: an extension hold panicked in drop (the shutdown continues).
    /// Std's default panic hook still prints the panic (with its payload) to stderr;
    /// this line never carries that payload.
    pub const EXT_HOLD_DROP_PANICKED: &str = "ext.hold_drop_panicked";
    /// stderr: an extension route handler panicked; the request answered
    /// `module_unavailable`. This line never carries the panic payload.
    pub const EXT_ROUTE_PANICKED: &str = "ext.route_panicked";
    /// stderr: an extension route returned error details that are not stable tokens.
    pub const EXT_ROUTE_DETAILS_DROPPED: &str = "ext.route_details_dropped";
    /// stderr: an extension route returned warnings with a non-token code or a blocked message.
    pub const EXT_ROUTE_WARNINGS_DROPPED: &str = "ext.route_warnings_dropped";
    /// stderr: an extension route returned error code unknown; answered `module_unavailable`.
    pub const EXT_ROUTE_CODE_REMAPPED: &str = "ext.route_code_remapped";
    /// stderr: an extension route skips the response leak scan (the registered reason).
    pub const EXT_ROUTE_SCAN_OPT_OUT: &str = "ext.route_scan_opt_out";

    // Objects the daemon does not start, available to embedders.
    /// stdout: an agent reply preview.
    pub const REPLY_AGENT_REPLY: &str = "reply.agent_reply";
    /// stderr: a verified webhook could not fire its trigger.
    pub const WEBHOOK_TRIGGER_SEND_FAILED: &str = "webhook.trigger_send_failed";
    /// stderr: the pre-turn checkpoint was not refreshed.
    pub const ROLLBACK_MARK_PRE_TURN_FAILED: &str = "rollback.mark_pre_turn_failed";
    /// stderr: refreshing the pre-turn checkpoint panicked.
    pub const ROLLBACK_MARK_PRE_TURN_PANICKED: &str = "rollback.mark_pre_turn_panicked";
    /// stderr: no fresh pre-turn checkpoint, so no workspace rollback.
    pub const ROLLBACK_NOT_ARMED: &str = "rollback.not_armed";
    /// stderr: the workspace rollback could not be constructed.
    pub const ROLLBACK_CTOR_FAILED: &str = "rollback.ctor_failed";
    /// stderr: the workspace rollback failed.
    pub const ROLLBACK_REVERT_FAILED: &str = "rollback.revert_failed";
    /// stderr: a `.meta.yaml` is kept because its directory retains content.
    pub const ROLLBACK_SIDECAR_KEPT: &str = "rollback.sidecar_kept";
    /// stderr: a stale `.meta.yaml` could not be removed.
    pub const ROLLBACK_SIDECAR_REMOVE_FAILED: &str = "rollback.sidecar_remove_failed";
    /// stderr: the compensating rollback commit failed.
    pub const ROLLBACK_COMPENSATING_COMMIT_FAILED: &str = "rollback.compensating_commit_failed";
    /// stderr: an in-process launch through `InProcessLauncher` failed.
    pub const ATTACH_LAUNCH_FAILED: &str = "attach.launch_failed";
    /// stderr: a declared agent alias folds to the reserved `user` namespace;
    /// the agent still boots (MODULE-003-AC-30).
    pub const AGENT_ALIAS_RESERVED: &str = "compose.agent_alias_reserved";

    /// Every key above, in catalogue order.
    pub const ALL: &[&str] = &[
        READY,
        CHANNELS_POST_MSG_DISABLED,
        AUTO_TICK_FAILED,
        AUTO_TICK_RUNNING,
        RECONCILIATION_WIRED,
        READINESS_WALK_FAILED,
        READINESS_WALK_SKIPPED,
        READINESS_WALK_TIMEOUT,
        SHUTTING_DOWN,
        AGENT_LOOP_WIRED,
        UI_DRIVER_REGISTERED,
        UI_CALLABLES,
        DRIVER_UPGRADED,
        DRIVER_UPGRADE_FAILED,
        MSG_LISTENER,
        MSG_LISTENER_STOPPED,
        MEMORY_INDEX_FALLBACK,
        HOOKS_LISTENER,
        HOOKS_LISTENER_STOPPED,
        PUMP_INVALID_IDENTITY,
        PUMP_DROPPED,
        CRASH_CASCADE_FAILED,
        AUTO_TICK_PENDING_CANCEL_CAP,
        AUTO_TICK_CANCEL_FAILED,
        AUTO_TICK_SETTLE_FAILED,
        COMPLETE_ROUND_FAILED,
        FRESH_INSTANCE_FAILED,
        PERCHILD_NO_FS_GRANT,
        PERCHILD_NO_GRANT,
        PERCHILD_UNBOUND,
        PERCHILD_NO_DRIVER,
        PERCHILD_DRIVER_RESOLVE_FAILED,
        PERCHILD_LOAD_FAILED,
        PERCHILD_INVALID_COMPONENT_ID,
        PERCHILD_COLON_COLLISION,
        PERCHILD_FORGET_FAILED,
        PERCHILD_HANDOVER,
        PERCHILD_HANDOVER_FAILED,
        PERCHILD_STALE_SERVE,
        L6_STOP_SLOW,
        MCP_WARN,
        MCP_LISTING_FAILED,
        MCP_STALE_FILE_REMOVED,
        MCP_TOOLS_NOT_SHOWN,
        REAP_DEFERRED_SETTLE_PANICKED,
        REAP_TURN_END_PANICKED,
        VLM_META_LOAD_FAILED,
        VLM_META_ENSURE_FAILED,
        VLM_META_UPDATE_FAILED,
        VLM_META_WRITE_FAILED,
        VLM_DESCRIPTION_SKIPPED,
        DATA_OP_TOOL_MISSING,
        PACKS_WARN,
        PACKS_RESCAN_FAILED,
        WALK_REGISTRY_READ_FAILED,
        GIT_REPO_NOT_MAIN,
        GIT_REPO_UNREADABLE,
        ROLLBACK_MEMORY_GIT_FAILED,
        KEYCHAIN_MIGRATED,
        ROLLBACK_MEMORY_NOT_REPO,
        ROLLBACK_MEMORY_UNAVAILABLE,
        DATA_TOOL_NOT_REGISTERED,
        CLIENT_API_HISTORY_UNAVAILABLE,
        PENDING_GRANTS_UNAVAILABLE,
        CLIENT_API_LISTENING,
        CLIENT_API_LISTENING_IN_PROCESS,
        CLIENT_API_UNAVAILABLE,
        FILES_CORE_UNAVAILABLE,
        CLIENT_API_REBOUND,
        CLIENT_API_MOVED,
        CLIENT_API_REBIND_FAILED,
        COMPOSE_CLIENT_API_DRAIN_OVERRUN,
        COMPOSE_CLIENT_API_SERVE_FAILED,
        COMPOSE_MSG_LISTENER_DRAIN_OVERRUN,
        COMPOSE_HOOKS_DRAIN_OVERRUN,
        COMPOSE_CLAIMED_PREFLIGHT_OVERRUN,
        COMPOSE_SIGN_IN_OVERRUN,
        COMPOSE_THREAD_JOIN_OVERRUN,
        EXT_SHUTDOWN_ABANDONED,
        EXT_SHUTDOWN_PANICKED,
        EXT_ON_STARTED_FAILED,
        EXT_ON_STARTED_PANICKED,
        EXT_TASK_PANICKED,
        EXT_TASKS_ABANDONED,
        EXT_HOST_FUNCTION_PANICKED,
        EXT_HOST_FUNCTION_ANSWER_INVALID,
        EXT_TOOL_PANICKED,
        EXT_INFERENCE_PORT_PANICKED,
        EXT_MESH_DISPATCH_PANICKED,
        EXT_HOLD_DROP_PANICKED,
        EXT_ROUTE_PANICKED,
        EXT_ROUTE_DETAILS_DROPPED,
        EXT_ROUTE_WARNINGS_DROPPED,
        EXT_ROUTE_CODE_REMAPPED,
        EXT_ROUTE_SCAN_OPT_OUT,
        REPLY_AGENT_REPLY,
        WEBHOOK_TRIGGER_SEND_FAILED,
        ROLLBACK_MARK_PRE_TURN_FAILED,
        ROLLBACK_MARK_PRE_TURN_PANICKED,
        ROLLBACK_NOT_ARMED,
        ROLLBACK_CTOR_FAILED,
        ROLLBACK_REVERT_FAILED,
        ROLLBACK_SIDECAR_KEPT,
        ROLLBACK_SIDECAR_REMOVE_FAILED,
        ROLLBACK_COMPENSATING_COMMIT_FAILED,
        ATTACH_LAUNCH_FAILED,
        AGENT_ALIAS_RESERVED,
    ];
}

#[cfg(test)]
mod tests {
    use super::log_keys;

    #[test]
    fn log_keys_are_unique_and_dotted() {
        let mut seen = std::collections::HashSet::new();
        for key in log_keys::ALL {
            assert!(seen.insert(*key), "duplicate log key {key}");
            let (group, name) = key.split_once('.').expect("key has a group");
            assert!(!group.is_empty() && !name.is_empty(), "malformed key {key}");
            assert!(
                key.chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_' || c == '.'),
                "key {key} is not lower_snake.dotted"
            );
        }
        assert_eq!(log_keys::ALL[0], log_keys::READY);
    }
}
