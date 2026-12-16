//! SYS-J-34 execution run-leg + owner termination isolation witnesses (SYS-AC-109).

use std::sync::Arc;
use std::time::Duration;

use advance_run_manager::RunManager;
use advance_scheduler::execution_reconciler::ExecutionReconcilerCascadeHandle;
use advance_scheduler::TriggerBusDispatch;
use advance_shared_types::agent_tree::{AgentId, AgentKind, AgentTreeSnapshot};
use advance_shared_types::event::Event;
use advance_shared_types::execution::{
    Environment, EventSource, EventTrigger, ExecutionId, ExecutionSpec, Lifecycle,
    ProgramEntrypoint, Target, Trigger, TriggerCardinality,
};
use advance_shared_types::traits::EventBusEmit;
use cap_lifecycle::{
    DefaultTerminateController, ExecutionTerminateCascade, FsWorkspaceCleanup, GrantRevokeCascade,
    MailboxFlushCascade, RunManagerCascade, TerminateController,
};
use serde_json::json;
use wit_component::ComponentEncoder;

use system_acceptance::{AgentSpec, Cap, GrantMode, SystemUnderTest, AGENT_ID};

const MINIMAL_CORE_BYTES: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-minimal.core.wasm");
const SKELETON: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-j01-skeleton.core.wasm");
const WHITELISTED_EVENT: &str = "git.commit";

fn component_bytes(core: &[u8]) -> Vec<u8> {
    ComponentEncoder::default()
        .validate(true)
        .module(core)
        .expect("core module wraps")
        .encode()
        .expect("component encoded")
}

fn evt(event_type: &str, payload: serde_json::Value) -> Event {
    Event::observability(event_type, "sys-j34-runleg", payload, None)
}

fn wasm_watcher_spec(id: &str, owner: &str, program_ref: &str, output_dir: &str) -> ExecutionSpec {
    ExecutionSpec {
        id: ExecutionId(id.into()),
        owner_agent_id: owner.into(),
        display_name: None,
        enabled: true,
        trigger: Trigger::Event(EventTrigger {
            cardinality: TriggerCardinality::Continuous,
            source: EventSource::EventBus {
                event_type: WHITELISTED_EVENT.into(),
                filter: None,
                debounce_ms: None,
                include_agent_commits: false,
                allow_self_trigger: false,
            },
        }),
        target: Target::Program {
            entrypoint: ProgramEntrypoint::WasmProgram {
                program_ref: program_ref.into(),
                config: json!({}),
            },
            output_dir: Some(output_dir.into()),
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: None,
            retry: None,
        },
        environment: Environment::Wasm,
        capabilities: Vec::new(),
        requested_grants: Vec::new(),
        sensitive_params: Vec::new(),
        limits: None,
        owner_device_id: None,
    }
}

async fn dispatch_until<F: Fn() -> bool>(sut: &SystemUnderTest, tag: &str, cond: F) -> bool {
    for i in 0..400u32 {
        if cond() {
            return true;
        }
        sut.trigger_bus().dispatch(evt(
            WHITELISTED_EVENT,
            json!({ "trigger_chain_id": format!("{tag}-{i}"), "chain_depth": 0 }),
        ));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cond()
}

#[tokio::test(flavor = "multi_thread")]
async fn sys_ac_109_admitted_watcher_runs_on_own_trigger_bytes_bound() {
    let sut = SystemUnderTest::builder()
        .with_triggers()
        .build(SKELETON)
        .await;
    let ws = sut.workspace_root();
    let min_bytes = component_bytes(MINIMAL_CORE_BYTES);
    let trunc_bytes = min_bytes[..min_bytes.len() / 2].to_vec();
    std::fs::write(ws.join("w-min.wasm"), &min_bytes).unwrap();
    std::fs::write(ws.join("w-trunc.wasm"), &trunc_bytes).unwrap();

    let rec = sut.execution_reconciler();
    rec.create_execution(wasm_watcher_spec(
        "w-min",
        AGENT_ID,
        "w-min.wasm",
        "out-min",
    ))
    .await
    .expect("admit valid wasm execution");
    rec.create_execution(wasm_watcher_spec(
        "w-trunc",
        AGENT_ID,
        "w-trunc.wasm",
        "out-trunc",
    ))
    .await
    .expect("admit truncated wasm execution");

    let min_bin = ws.join("out-min/result.bin");
    let trunc_bin = ws.join("out-trunc/result.bin");
    let fired = dispatch_until(&sut, "chain-109", || {
        min_bin.exists()
            && sut.events().iter().any(|e| {
                e.event_type == "execution.error"
                    && e.payload.get("execution_id").and_then(|v| v.as_str()) == Some("w-trunc")
            })
    })
    .await;
    assert!(
        fired,
        "valid wasm execution wrote result.bin and truncated wasm emitted execution.error"
    );

    let got: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&min_bin).unwrap()).expect("json output");
    assert!(got.get("state_bytes").is_some());
    assert!(
        !trunc_bin.exists(),
        "truncated bytes never produced result.bin"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sys_ac_109_terminate_submitter_does_not_remove_component() {
    struct DiscardBus;
    impl EventBusEmit for DiscardBus {
        fn emit(&self, _e: Event) {}
    }

    let specs = vec![
        AgentSpec {
            id: "agent:root".into(),
            kind: AgentKind::Root,
            parent: None,
            caps: vec![Cap::Fs],
            capabilities: vec![],
        },
        AgentSpec {
            id: "agent:child-a".into(),
            kind: AgentKind::Child,
            parent: Some("agent:root".into()),
            caps: vec![Cap::Fs],
            capabilities: vec![],
        },
    ];
    let sut = SystemUnderTest::builder()
        .agents(&specs)
        .with_triggers()
        .grant(GrantMode::Real)
        .build(SKELETON)
        .await;

    let ws = sut.workspace_root();
    std::fs::write(ws.join("w-term.wasm"), component_bytes(MINIMAL_CORE_BYTES)).unwrap();

    let spawner = sut.spawner().expect(".agents() configures the spawner");
    let tree = spawner.tree().clone();
    let grant_store = sut.grant_store().expect("GrantMode::Real");
    let mailbox_store = sut.mailbox_store();
    let rec = sut.execution_reconciler();

    rec.create_execution(wasm_watcher_spec(
        "w-child",
        "child-a",
        "w-term.wasm",
        "out-child",
    ))
    .await
    .expect("child-a owns w-child");
    rec.create_execution(wasm_watcher_spec(
        "w-root",
        "root",
        "w-term.wasm",
        "out-root",
    ))
    .await
    .expect("root owns w-root");

    let root_bin = ws.join("out-root/result.bin");
    assert!(dispatch_until(&sut, "pre-term", || root_bin.exists()).await);

    let run_mgr = RunManager::new_arc(Arc::new(DiscardBus));
    let exec_cascade = Arc::new(ExecutionTerminateCascade::new(Arc::new(
        ExecutionReconcilerCascadeHandle::new(Arc::clone(rec)),
    )));
    let controller = DefaultTerminateController::new(
        tree.clone(),
        Arc::new(GrantRevokeCascade::new(Arc::clone(grant_store))),
        Arc::new(MailboxFlushCascade::new(Arc::clone(&mailbox_store))),
        Arc::new(RunManagerCascade::new(run_mgr).with_execution_cascade(exec_cascade)),
        Arc::new(FsWorkspaceCleanup::new(tree.workspace_root().to_path_buf())),
    );

    controller
        .terminate_child("root", "child-a")
        .expect("terminate child-a");

    assert!(!tree
        .snapshot()
        .nodes
        .iter()
        .any(|n| n.id == AgentId("child-a".into())));
    assert!(
        sut.execution_store()
            .get_execution("w-child")
            .unwrap()
            .is_none(),
        "terminating child-a cascades its own executions"
    );
    assert!(
        sut.execution_store()
            .get_execution("w-root")
            .unwrap()
            .is_some(),
        "root's execution survives child-a's termination untouched"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = std::fs::remove_file(&root_bin);
    assert!(dispatch_until(&sut, "post-term", || root_bin.exists()).await);
}
