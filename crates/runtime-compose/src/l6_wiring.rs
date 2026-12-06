//! L6 consolidation at the runtime's composition root (PRD §11.3.3 L6 stage 2: a
//! background runnable).
//!
//! The pieces live HERE rather than in cap-memory so cap-memory keeps NO dependency on
//! `advance-git` (the committer), `advance-scheduler` (the `component.*` events) or the
//! runtime's tasks — preserving the acyclic crate graph:
//!
//! 1. [`GitQueueL6Committer`] — a production `cap_memory::L6Committer` over
//!    `advance_git::GitCommitQueue` (CONTRACT-020): a REAL on-disk commit with
//!    `CommitType::L6`, awaited under [`L6_COMMIT_TIMEOUT`] (the git worker runs on
//!    tokio's blocking pool; nothing here blocks the runtime).
//!
//! 2. [`L6Runs`] — the L6 runs of one home: one at a time (a run holds the home's slot
//!    until it ends), each cancellable by agent. [`L6Spawner`] is the
//!    `cap_memory::L6Dispatch` post-processor Step 9 starts runs through: Step 9 takes the
//!    slot, sets the lease, emits `memory.l6_consolidation_due` and starts the run, which
//!    goes on in a task of its own — the turn never waits for it. A run that ends well
//!    clears its lease (PRD Step 5) and emits `component.finished` with the lease id; one
//!    that fails emits `component.error` (the lease as the runnable's failure branches
//!    leave it); one that is cancelled (terminate, rollback-memory, shutdown) or outlives
//!    its lease's timeout is stopped, its lease cleared, and `component.error` emitted
//!    (`error_type` `killed` / `timeout`).
//!
//! 3. [`attach_l6`] — wires the above onto a `Components`, SHARING the live
//!    `store` / `lease` / `l6_emitter` (the `EventBusL6Emitter`) / `clock` /
//!    `cursor_store` Arcs (HARD REQUIREMENT — a fresh lease would make Step 9's confirm
//!    and the runnable's lease gate diverge → `LeaseLost` every run; the cursor store is
//!    the home's one, which rollback-memory resets).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use advance_shared_types::agent_tree::AgentTreeSnapshot;
use advance_shared_types::memory::{L6Context, L6Error, L6Handler};
use advance_shared_types::traits::EventBusEmit;
use async_trait::async_trait;
use cap_fs::{DefaultVirtualPathResolver, VirtualPathResolver};
use cap_memory::l6::{CommitFile, ComponentFinished, FileBlobResolver, L6Runnable};
use cap_memory::{Components, L6CommitError, L6Committer, L6Dispatch, L6RunControl, L6Start};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

/// Upper bound on how long an L6 commit may wait for the git queue's reply. Normal L6
/// commits of small memory files resolve in milliseconds; this only bounds a pathological
/// case (git worker stuck on the per-repo coord mutex / libgit2 / a slow filesystem) so a
/// hung commit fails the L6 run (the commit-failure branch: lease kept, retry after a
/// wait) instead of holding the run until its lease times out.
const L6_COMMIT_TIMEOUT: Duration = Duration::from_secs(30);

/// The component type of the L6 runnable in `component.*` events.
const L6_COMPONENT_TYPE: &str = "l6";

/// Production `L6Committer`: translate the L6 `CommitFile` set into a single
/// `advance_git` `CommitRequest` (`CommitType::L6`, initiator `runtime:l6`) and
/// commit it through the live `GitCommitQueue`.
pub struct GitQueueL6Committer {
    queue: Arc<dyn advance_git::GitCommitQueue>,
    /// Resolves a relative `CommitFile.vpath` against the git workdir root. In
    /// the production (`fs_root`-rooted) path the runnable emits ABSOLUTE vpaths,
    /// so this is only the fallback for a relative vpath.
    workspace_root: PathBuf,
}

impl GitQueueL6Committer {
    pub fn new(queue: Arc<dyn advance_git::GitCommitQueue>, workspace_root: PathBuf) -> Self {
        Self {
            queue,
            workspace_root,
        }
    }
}

#[async_trait]
impl L6Committer for GitQueueL6Committer {
    async fn commit(
        &self,
        agent_id: &str,
        batch_id: &str,
        files: &[CommitFile],
    ) -> Result<String, L6CommitError> {
        let paths: Vec<PathBuf> = files
            .iter()
            .map(|f| {
                let p = Path::new(&f.vpath);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    self.workspace_root.join(p)
                }
            })
            .collect();
        let req = advance_git::CommitRequest::new(
            agent_id,
            // The queue prepends `[<type>] [<initiator>] ` (commit_queue.rs),
            // so the message here is just the free-form trailing text — the
            // final commit reads `[l6] [runtime:l6] L6 consolidation batch <id>`.
            format!("L6 consolidation batch {batch_id}"),
            paths,
            advance_git::CommitType::L6,
            "runtime:l6",
        );
        match tokio::time::timeout(L6_COMMIT_TIMEOUT, self.queue.submit(req)).await {
            Ok(Ok(Ok(oid))) => Ok(oid.to_string()),
            Ok(Ok(Err(e))) => Err(L6CommitError::Failed(format!("{e:?}"))),
            Ok(Err(_canceled)) => Err(L6CommitError::Failed(
                "git commit worker closed (oneshot canceled)".to_string(),
            )),
            Err(_elapsed) => Err(L6CommitError::Failed(format!(
                "git commit timed out after {}s",
                L6_COMMIT_TIMEOUT.as_secs()
            ))),
        }
    }
}

/// The L6 runs of one home (PRD §11.3.3 L6 stage 2): one at a time — a run holds the
/// home's slot until it ends — and each can be cancelled by agent. Every post-processor of
/// the home (the root's and each child's) starts its runs through an [`L6Spawner`] over
/// the same `L6Runs`. An agent's runs can be held ([`Self::hold_now`]): rollback-memory
/// holds them while it restores the agent's memory, terminate while it hands the agent's
/// knowledge over. The home's stop closes them ([`Self::cancel_all_and_wait`]): no run
/// starts after.
pub struct L6Runs {
    slot: Arc<Semaphore>,
    state: Arc<Mutex<RunsState>>,
    next_id: AtomicU64,
}

#[derive(Default)]
struct RunsState {
    running: HashMap<String, RunningL6>,
    /// How many holds each agent's runs are under ([`L6Runs::hold_now`]): none of its runs
    /// starts while one is kept.
    held: HashMap<String, usize>,
    /// The home is stopping: no run starts.
    closed: bool,
}

impl RunsState {
    fn may_start(&self, agent_id: &str) -> bool {
        !self.closed && !self.held.contains_key(agent_id)
    }
}

fn lock_state(state: &Mutex<RunsState>) -> std::sync::MutexGuard<'_, RunsState> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct RunningL6 {
    id: u64,
    cancel: CancellationToken,
    /// Closed when the run's task ends.
    ended: watch::Receiver<()>,
}

/// A hold on an agent's L6 runs ([`L6Runs::hold_now`]): none of them starts until it is
/// dropped.
pub struct L6RunsHold {
    state: Arc<Mutex<RunsState>>,
    agent_id: String,
    stopped_a_run: bool,
}

impl L6RunsHold {
    /// Whether a run of the agent was going when the hold was taken — cancelled then, it ends
    /// at its next await ([`L6Runs::wait`]). Read under the lock runs register by: no other
    /// run of the agent starts after the hold.
    pub fn stopped_a_run(&self) -> bool {
        self.stopped_a_run
    }
}

impl Drop for L6RunsHold {
    fn drop(&mut self) {
        let mut state = lock_state(&self.state);
        let last = match state.held.get_mut(&self.agent_id) {
            Some(count) => {
                *count = count.saturating_sub(1);
                *count == 0
            }
            None => false,
        };
        if last {
            state.held.remove(&self.agent_id);
        }
    }
}

impl std::fmt::Debug for L6RunsHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L6RunsHold")
            .field("agent_id", &self.agent_id)
            .field("stopped_a_run", &self.stopped_a_run)
            .finish()
    }
}

impl L6Runs {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            slot: Arc::new(Semaphore::new(1)),
            state: Arc::new(Mutex::new(RunsState::default())),
            next_id: AtomicU64::new(1),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, RunsState> {
        lock_state(&self.state)
    }

    /// Whether a run of `agent_id` may start now: the home is not stopping, and the agent's
    /// runs are not held.
    fn may_start(&self, agent_id: &str) -> bool {
        self.state().may_start(agent_id)
    }

    /// Register `agent_id`'s run — or not, when the home is stopping or the agent's runs are
    /// held (`None`: the run does not start). Under the lock [`Self::hold_now`] and
    /// [`Self::cancel_all_and_wait`] take: a run registers before them, and they cancel it,
    /// or not at all.
    fn register(
        &self,
        agent_id: &str,
        cancel: CancellationToken,
        ended: watch::Receiver<()>,
    ) -> Option<u64> {
        let mut state = self.state();
        if !state.may_start(agent_id) {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        state
            .running
            .insert(agent_id.to_string(), RunningL6 { id, cancel, ended });
        Some(id)
    }

    fn deregister(&self, agent_id: &str, id: u64) {
        let mut state = self.state();
        if state.running.get(agent_id).is_some_and(|r| r.id == id) {
            state.running.remove(agent_id);
        }
    }

    /// Whether a run of `agent_id`'s L6 is going.
    pub fn is_running(&self, agent_id: &str) -> bool {
        self.state().running.contains_key(agent_id)
    }

    /// Wait until `agent_id`'s run, if one is going, has ended; it is not cancelled.
    pub async fn wait(&self, agent_id: &str) {
        let ended = self
            .state()
            .running
            .get(agent_id)
            .map(|run| run.ended.clone());
        if let Some(mut ended) = ended {
            // `changed` fails once the run's task has dropped the sender: it has ended.
            while ended.changed().await.is_ok() {}
        }
    }

    /// Wait until every run going now has ended; none is cancelled.
    pub async fn wait_all(&self) {
        let ended: Vec<watch::Receiver<()>> = self
            .state()
            .running
            .values()
            .map(|run| run.ended.clone())
            .collect();
        for mut run in ended {
            while run.changed().await.is_ok() {}
        }
    }

    /// Hold `agent_id`'s runs: its run, if one is going, is cancelled — it stops at its next
    /// await; [`Self::wait`] waits for that, and the hold tells whether there was one
    /// ([`L6RunsHold::stopped_a_run`]) —, and none of its runs starts until the hold is
    /// dropped.
    pub fn hold_now(&self, agent_id: &str) -> L6RunsHold {
        let mut state = self.state();
        let count = state.held.entry(agent_id.to_string()).or_insert(0);
        *count = count.saturating_add(1);
        let stopped_a_run = match state.running.get(agent_id) {
            Some(run) => {
                run.cancel.cancel();
                true
            }
            None => false,
        };
        L6RunsHold {
            state: Arc::clone(&self.state),
            agent_id: agent_id.to_string(),
            stopped_a_run,
        }
    }

    /// Close the home's runs — none starts after —, cancel every run going and wait until
    /// each has ended, for at most `bound`. Whether all ended within it.
    pub async fn cancel_all_and_wait(&self, bound: Duration) -> bool {
        let ended: Vec<watch::Receiver<()>> = {
            let mut state = self.state();
            state.closed = true;
            state
                .running
                .values()
                .map(|run| {
                    run.cancel.cancel();
                    run.ended.clone()
                })
                .collect()
        };
        tokio::time::timeout(bound, async move {
            for mut run in ended {
                while run.changed().await.is_ok() {}
            }
        })
        .await
        .is_ok()
    }
}

/// What the L6 runs of one home share: the agents' cursors (one store, so the trigger, the
/// run and rollback-memory read and write the same cursor) and the runs ([`L6Runs`]).
#[derive(Clone, Debug)]
pub struct L6Home {
    pub cursors: Arc<cap_memory::L6CursorStore>,
    pub runs: Arc<L6Runs>,
}

impl L6Home {
    /// The home whose memory layout resolves each agent's workspace `.agent/memory` folder.
    pub fn with_layout(layout: Arc<cap_memory::MemoryLayout>) -> Self {
        Self {
            cursors: Arc::new(cap_memory::L6CursorStore::with_layout(layout)),
            runs: L6Runs::new(),
        }
    }

    /// The home whose default memory root is `memory_root` (`<workspace>/.agent/memory`).
    pub fn new(memory_root: PathBuf) -> Self {
        Self::with_layout(Arc::new(cap_memory::MemoryLayout::workspace_rooted(
            memory_root,
        )))
    }
}

#[async_trait]
impl L6RunControl for L6Runs {
    async fn hold(&self, agent_id: &str) -> cap_memory::L6Hold {
        let hold = self.hold_now(agent_id);
        self.wait(agent_id).await;
        cap_memory::L6Hold::new(hold)
    }
}

impl std::fmt::Debug for L6Runs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state();
        f.debug_struct("L6Runs")
            .field("running", &state.running.len())
            .field("held", &state.held.len())
            .field("closed", &state.closed)
            .finish()
    }
}

/// Production `L6Dispatch`: starts an agent's L6 run, in a task of its own, over the
/// home's [`L6Runs`].
pub struct L6Spawner {
    runs: Arc<L6Runs>,
    runnable: Arc<L6Runnable>,
    /// `Arc<dyn EventBusEmit>` is the exact type the `component.*` emit helpers take.
    bus: Arc<dyn EventBusEmit>,
    /// The lease's timeout: a run still going then is stopped.
    ttl: Duration,
}

impl L6Spawner {
    pub fn new(runs: Arc<L6Runs>, runnable: Arc<L6Runnable>, bus: Arc<dyn EventBusEmit>) -> Self {
        Self {
            runs,
            runnable,
            bus,
            ttl: Duration::from_secs(cap_memory::l6::DEFAULT_LEASE_TTL_SECS),
        }
    }

    /// The same, stopping a run that is still going after `ttl` (tests).
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }
}

impl L6Dispatch for L6Spawner {
    fn try_reserve(&self, agent_id: &str) -> Option<Box<dyn L6Start>> {
        // A run that may not start (the home is stopping, or the agent's runs are held)
        // takes no slot.
        if !self.runs.may_start(agent_id) {
            return None;
        }
        let permit = Arc::clone(&self.runs.slot).try_acquire_owned().ok()?;
        Some(Box::new(ReservedL6 {
            permit,
            runs: Arc::clone(&self.runs),
            runnable: Arc::clone(&self.runnable),
            bus: Arc::clone(&self.bus),
            ttl: self.ttl,
            agent_id: agent_id.to_string(),
        }))
    }
}

/// The home's slot, taken for one agent's run.
struct ReservedL6 {
    permit: OwnedSemaphorePermit,
    runs: Arc<L6Runs>,
    runnable: Arc<L6Runnable>,
    bus: Arc<dyn EventBusEmit>,
    ttl: Duration,
    agent_id: String,
}

impl L6Start for ReservedL6 {
    fn start(self: Box<Self>, lease_token: String) {
        let ReservedL6 {
            permit,
            runs,
            runnable,
            bus,
            ttl,
            agent_id,
        } = *self;
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            // No runtime to run it in: the lease is cleared and a later turn end retries.
            runnable.lease.release(&agent_id, &lease_token);
            return;
        };
        let cancel = CancellationToken::new();
        let (ended_tx, ended_rx) = watch::channel(());
        let Some(id) = runs.register(&agent_id, cancel.clone(), ended_rx) else {
            // The home began to stop, or the agent's runs were held, since the slot was
            // taken: the run does not start, its lease is cleared, and a later turn end tries
            // again.
            runnable.lease.release(&agent_id, &lease_token);
            return;
        };
        // Built before the task is spawned: the run's place is given up however its task
        // ends, even dropped before it ran (the runtime stopping as it is spawned).
        let mut registered = Registered {
            runs,
            agent_id,
            id,
            unfinished: Some((Arc::clone(&runnable), lease_token.clone(), Arc::clone(&bus))),
            permit: Some(permit),
            ended: Some(ended_tx),
        };
        rt.spawn(async move {
            run_l6(
                &runnable,
                &bus,
                &registered.agent_id,
                lease_token,
                ttl,
                &cancel,
            )
            .await;
            registered.unfinished = None;
        });
    }
}

/// A run's place in [`L6Runs`], given up when the run's task ends — however it ends, even
/// dropped before it ran. A run that did not come to its end has its lease cleared: one that
/// panicked has its failure noted, so the agent's next run waits out the cursor's back-off
/// rather than the lease's time; one whose task was dropped without a panic (the runtime
/// stopped under it) is reported stopped (`killed`), as a cancelled run is, and is no failure.
struct Registered {
    runs: Arc<L6Runs>,
    agent_id: String,
    id: u64,
    /// The run's runnable, lease and bus, while the run has not come to its end.
    unfinished: Option<(Arc<L6Runnable>, String, Arc<dyn EventBusEmit>)>,
    /// The home's slot, given back after the run's place.
    permit: Option<OwnedSemaphorePermit>,
    /// Dropped last: whoever waits for the run's end ([`L6Runs::wait`]) finds its place and
    /// the slot given up.
    ended: Option<watch::Sender<()>>,
}

impl Drop for Registered {
    fn drop(&mut self) {
        if let Some((runnable, lease_token, bus)) = self.unfinished.take() {
            runnable.lease.release(&self.agent_id, &lease_token);
            if std::thread::panicking() {
                runnable.note_failure(&self.agent_id, None);
                advance_scheduler::emit_component_error(
                    Some(&bus),
                    runnable.component_id.as_str(),
                    L6_COMPONENT_TYPE,
                    "l6 run panicked",
                );
            } else {
                advance_scheduler::emit_component_error_typed(
                    Some(&bus),
                    runnable.component_id.as_str(),
                    L6_COMPONENT_TYPE,
                    "killed",
                    "l6 run stopped",
                );
            }
        }
        self.runs.deregister(&self.agent_id, self.id);
        drop(self.permit.take());
        drop(self.ended.take());
    }
}

/// A run of an agent registered as a run's task registers it, for the tests of what holds
/// and terminates do while a run is going: dropping it ends the run.
#[cfg(test)]
pub(crate) struct RunForTest {
    runs: Arc<L6Runs>,
    agent_id: String,
    id: u64,
    pub(crate) cancel: CancellationToken,
    _ended: watch::Sender<()>,
}

#[cfg(test)]
impl Drop for RunForTest {
    fn drop(&mut self) {
        self.runs.deregister(&self.agent_id, self.id);
    }
}

#[cfg(test)]
impl L6Runs {
    /// Register a run of `agent_id`, as [`ReservedL6::start`]'s task does.
    pub(crate) fn run_for_test(self: &Arc<Self>, agent_id: &str) -> RunForTest {
        let cancel = CancellationToken::new();
        let (ended, waits) = watch::channel(());
        let id = self
            .register(agent_id, cancel.clone(), waits)
            .expect("the agent's runs may start");
        RunForTest {
            runs: Arc::clone(self),
            agent_id: agent_id.to_string(),
            id,
            cancel,
            _ended: ended,
        }
    }
}

enum Ended {
    Done,
    Failed(L6Error),
    Killed,
    TimedOut,
}

/// One L6 run: the runnable, stopped when `cancel` fires or `ttl` passes.
async fn run_l6(
    runnable: &L6Runnable,
    bus: &Arc<dyn EventBusEmit>,
    agent_id: &str,
    lease_token: String,
    ttl: Duration,
    cancel: &CancellationToken,
) {
    let component_id = runnable.component_id.as_str();
    let ctx = L6Context {
        agent_id: agent_id.to_string(),
        triggered_at: runnable.clock.now(),
        cursor: runnable.cursor_store.read(agent_id),
        lease_token: lease_token.clone(),
    };
    let started = std::time::Instant::now();
    advance_scheduler::emit_component_started(Some(bus), component_id, L6_COMPONENT_TYPE);
    let ended = tokio::select! {
        biased;
        () = cancel.cancelled() => Ended::Killed,
        r = tokio::time::timeout(ttl, runnable.handle(ctx)) => match r {
            Ok(Ok(_)) => Ended::Done,
            Ok(Err(e)) => Ended::Failed(e),
            Err(_elapsed) => Ended::TimedOut,
        },
    };
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match ended {
        Ended::Done => {
            // PRD Step 5: the lease is cleared after the commit; its id comes back with
            // `component.finished` (a digest on the bus, never the token).
            runnable.on_component_finished(
                agent_id,
                &ComponentFinished {
                    component_id: component_id.to_string(),
                    lease_id: lease_token.clone(),
                },
            );
            advance_scheduler::emit_component_finished_with_lease(
                Some(bus),
                component_id,
                L6_COMPONENT_TYPE,
                elapsed_ms,
                &advance_scheduler::RunStatus::Completed,
                &cap_memory::events::lease_id_digest(&lease_token),
            );
        }
        Ended::Failed(e) => {
            // component.error carries a COARSE, variant-based reason — NOT the raw `{e:?}`
            // Debug, whose StorageError/GitCommitFailed strings embed ABSOLUTE filesystem
            // paths (OS username + workspace layout).
            advance_scheduler::emit_component_error(
                Some(bus),
                component_id,
                L6_COMPONENT_TYPE,
                coarse_l6_error(&e),
            );
        }
        Ended::Killed => {
            runnable.lease.release(agent_id, &lease_token);
            advance_scheduler::emit_component_error_typed(
                Some(bus),
                component_id,
                L6_COMPONENT_TYPE,
                "killed",
                "l6 run stopped",
            );
        }
        Ended::TimedOut => {
            runnable.lease.release(agent_id, &lease_token);
            runnable.note_failure(agent_id, None);
            advance_scheduler::emit_component_error_typed(
                Some(bus),
                component_id,
                L6_COMPONENT_TYPE,
                "timeout",
                "l6 run outlived its lease",
            );
        }
    }
}

/// Map an `L6Error` to a fixed, path-free reason string for the `component.error`
/// observability payload (adversarial r1 #3 — no absolute paths / PII on the bus).
fn coarse_l6_error(e: &L6Error) -> &'static str {
    match e {
        L6Error::LlmFailure(_) => "l6 classify or synthesis failure",
        L6Error::StorageError(_) => "l6 storage write failed",
        L6Error::GitCommitFailed(_) => "l6 git commit failed",
        L6Error::LeaseLost => "l6 lease lost",
        L6Error::BudgetExhausted => "l6 budget exhausted",
    }
}

/// Production `FileBlobResolver` (Wave-9 Lane B): resolve a file-ref's `(agent_id, vpath)`
/// to a physical path via the MODULE-002 `VirtualPathResolver`, then compute the CURRENT
/// git blob OID of the on-disk content via `advance_git::blob_oid_of_file`. This is the
/// "MODULE-002 blob lookup" the L6 `ResolverStalenessProbe` (cap-memory) consumes.
///
/// **Conservative fail-safe**: `resolve_read` enforces the real territory/traversal/
/// symlink/ASCII/depth/hidden defenses — ANY reject (or a missing/unreadable file) yields
/// `None`, which the probe treats as "not resolved" ⇒ Stale ⇒ orphaned. The only divergence
/// direction is over-orphaning (never a false Valid), the safe failure mode for a staleness
/// probe whose downstream effect is exclude-from-synthesis. The blob identity itself is the
/// REAL git blob OID of current content (causal, not a seeded set).
pub struct GitBlobFileResolver {
    resolver: Arc<dyn VirtualPathResolver>,
}

impl GitBlobFileResolver {
    pub fn new(resolver: Arc<dyn VirtualPathResolver>) -> Self {
        Self { resolver }
    }
}

impl FileBlobResolver for GitBlobFileResolver {
    fn current_blob(&self, agent_id: &str, vpath: &str) -> Option<String> {
        // resolve_read applies the full MODULE-002 path-safety policy; any Err
        // (unknown agent / `..` / absolute / non-ASCII / depth>32 / hidden-`.advance` /
        // symlinked component) → None → Stale (fail-safe, never falsely Valid).
        let physical = self.resolver.resolve_read(agent_id, vpath).ok()?;
        // `None` if the file is gone / unreadable (the conservative "no current blob").
        advance_git::blob_oid_of_file(&physical)
    }
}

/// Build the production L6 stale-resolver: the `GitBlobFileResolver` over a real
/// MODULE-002 `DefaultVirtualPathResolver`. `agent_tree` is the live MODULE-005 snapshot
/// (Some iff `fs` declared); when absent we fall back to `EmptyAgentTree` (every
/// `resolve_read` → NotFound → None → Stale — conservative, identical to the pre-Lane-B
/// empty-stub behaviour) — mirroring the start.rs:740 substitution. We ALWAYS build the
/// real resolver on the production path (NOT gated on `agent_tree.is_some()`) so the probe
/// is never silently wired-out under an llm-but-no-fs agent (the sole FileRef producer is
/// the llm-gated VLM `DescriptionIndexer`, not fs-gated). The empty-stub path is reached
/// only by the harness's byte-identical [`attach_l6`] shim (which passes `None`).
pub fn build_l6_stale_resolver(
    workspace_root: PathBuf,
    agent_tree: Option<Arc<dyn AgentTreeSnapshot>>,
) -> Arc<dyn FileBlobResolver> {
    let tree: Arc<dyn AgentTreeSnapshot> =
        agent_tree.unwrap_or_else(|| Arc::new(crate::context_wiring::EmptyAgentTree));
    let resolver: Arc<dyn VirtualPathResolver> =
        Arc::new(DefaultVirtualPathResolver::new(workspace_root, tree));
    Arc::new(GitBlobFileResolver::new(resolver))
}

/// Wire the production L6 construction onto `components` and return it.
///
/// Shares the live `store` / `lease` / `l6_emitter` / `clock` / `cursor_store` Arcs out of
/// `components` (HARD REQUIREMENT; the caller puts the home's cursor store on `components`
/// first — the one rollback-memory resets), builds the [`GitQueueL6Committer`] +
/// [`L6Runnable`] + [`L6Spawner`] over `runs` (the home's), and attaches the spawner.
///
/// `workspace_root` is the git workdir (for the committer's relative-vpath
/// fallback); `mem_root` is `<workspace>/.agent/memory` (the skill-candidate store root,
/// and the runnable's memory root when the store is not kept on disk).
///
/// `classifier` is INJECTED: production passes the real `LlmL6Classifier` (dials
/// MODULE-009 CONTRACT-081); the system-acceptance harness passes `StubL6Classifier` so
/// its scripted-FIFO loopback is NOT consumed.
pub fn attach_l6(
    components: Components,
    classifier: Arc<dyn cap_memory::l6::L6Classifier + Send + Sync>,
    git_queue: Arc<dyn advance_git::GitCommitQueue>,
    workspace_root: PathBuf,
    mem_root: PathBuf,
    runs: Arc<L6Runs>,
) -> Components {
    // A `None` stale-resolver ⇒ the empty `InMemoryStalenessProbe` (the harness path).
    attach_l6_with_stale_resolver(
        components,
        classifier,
        git_queue,
        workspace_root,
        mem_root,
        None,
        runs,
    )
}

/// Like [`attach_l6`] but with an optional production `FileBlobResolver`.
/// `Some(resolver)` ⇒ the L6 Step-1 probe is the real `ResolverStalenessProbe` (MODULE-002
/// blob lookup); `None` ⇒ the empty `InMemoryStalenessProbe` (the harness path).
/// Production (`build_live_post_processor`) ALWAYS passes `Some(build_l6_stale_resolver(..))`.
pub fn attach_l6_with_stale_resolver(
    components: Components,
    classifier: Arc<dyn cap_memory::l6::L6Classifier + Send + Sync>,
    git_queue: Arc<dyn advance_git::GitCommitQueue>,
    workspace_root: PathBuf,
    mem_root: PathBuf,
    stale_resolver: Option<Arc<dyn FileBlobResolver>>,
    runs: Arc<L6Runs>,
) -> Components {
    attach_l6_with_synthesis(
        components,
        classifier,
        git_queue,
        workspace_root,
        mem_root,
        stale_resolver,
        None,
        runs,
    )
}

/// Wire the full production L6 runnable onto `components`, including an optional
/// `SynthesisGenerator`, the durable `SqliteIndex` for vector clustering, and the active
/// tasks directory for completed-task syntheses.
#[allow(clippy::too_many_arguments)]
pub fn attach_l6_with_synthesis(
    components: Components,
    classifier: Arc<dyn cap_memory::l6::L6Classifier + Send + Sync>,
    git_queue: Arc<dyn advance_git::GitCommitQueue>,
    workspace_root: PathBuf,
    mem_root: PathBuf,
    stale_resolver: Option<Arc<dyn FileBlobResolver>>,
    synthesis_gen: Option<Arc<dyn cap_memory::l6::SynthesisGenerator + Send + Sync>>,
    runs: Arc<L6Runs>,
) -> Components {
    let staleness: Arc<dyn cap_memory::l6::StalenessProbe + Send + Sync> = match stale_resolver {
        Some(resolver) => Arc::new(cap_memory::l6::ResolverStalenessProbe::new(resolver)),
        None => Arc::new(cap_memory::l6::InMemoryStalenessProbe::new()),
    };
    let committer: Arc<dyn L6Committer + Send + Sync> =
        Arc::new(GitQueueL6Committer::new(git_queue, workspace_root));
    let mut runnable = cap_memory::l6::L6Runnable::new(
        "memory.l6",
        Arc::clone(&components.clock),
        Arc::new(cap_memory::l6::UuidBatchIdSource),
        // Share the live Arcs by reference (NOT fresh constructions).
        Arc::clone(&components.store),
        Arc::clone(&components.lease),
        staleness,
        Arc::new(cap_memory::l6::L6ClusterBuilder::new()),
        classifier,
        committer,
        Arc::clone(&components.l6_emitter),
        Arc::clone(&components.cursor_store),
    )
    .with_fs_root(mem_root.clone())
    .with_sqlite_index(components.sqlite_index())
    // The L6 producer writes skill candidates to `<mem_root>/_skill_candidates.jsonl` —
    // the SAME flat file the cap-skills consumer host-fns read (wired via
    // `with_candidate_dir(<ws>/.agent/memory)` in `wiring.rs`).
    .with_skill_candidate_store(Arc::new(cap_memory::SkillCandidateStore::in_dir(&mem_root)));
    if let Some(tasks_root) = components.tasks_root() {
        runnable = runnable.with_tasks_root(tasks_root.to_path_buf());
    }
    if let Some(gen) = synthesis_gen {
        runnable = runnable.with_synthesis(gen);
    }
    // `Components.event_bus` is `Arc<dyn EventBusEmit + Send + Sync>`; coerce to the plain
    // `Arc<dyn EventBusEmit>` the emit helpers take, at a plain `let`-binding.
    let bus_ss = Arc::clone(&components.event_bus);
    let bus: Arc<dyn EventBusEmit> = bus_ss;
    let spawner = L6Spawner::new(runs, Arc::new(runnable), bus);
    components.with_l6_handler(Arc::new(spawner))
}

#[cfg(test)]
mod adv_r1_tests {
    use super::coarse_l6_error;
    use advance_shared_types::memory::L6Error;

    /// SAT-C adversarial r1 (#3): the `component.error` reason is a fixed,
    /// path-free string per L6Error variant — it never forwards the raw `{e:?}`
    /// Debug (which embeds absolute filesystem paths / OS username) onto the bus.
    #[test]
    fn coarse_l6_error_is_path_free_and_variant_mapped() {
        // A StorageError whose inner string contains an absolute path must NOT
        // leak that path through the coarse reason.
        let leaky = L6Error::StorageError(
            "synthesis write: /Users/secret/.agent/memory/abc/syntheses/x.md: ENOSPC".to_string(),
        );
        let reason = coarse_l6_error(&leaky);
        assert_eq!(reason, "l6 storage write failed");
        assert!(
            !reason.contains('/'),
            "reason must not contain any path: {reason}"
        );
        assert!(
            !reason.contains("secret"),
            "reason must not leak inner content"
        );

        assert_eq!(
            coarse_l6_error(&L6Error::GitCommitFailed("/abs/path: boom".into())),
            "l6 git commit failed"
        );
        assert_eq!(coarse_l6_error(&L6Error::LeaseLost), "l6 lease lost");
        assert_eq!(
            coarse_l6_error(&L6Error::BudgetExhausted),
            "l6 budget exhausted"
        );
        assert_eq!(
            coarse_l6_error(&L6Error::LlmFailure("x".into())),
            "l6 classify or synthesis failure"
        );
        // Every variant's reason is path-free.
        for e in [
            L6Error::LlmFailure("/x".into()),
            L6Error::StorageError("/x".into()),
            L6Error::GitCommitFailed("/x".into()),
            L6Error::LeaseLost,
            L6Error::BudgetExhausted,
        ] {
            assert!(!coarse_l6_error(&e).contains('/'));
        }
    }
}
