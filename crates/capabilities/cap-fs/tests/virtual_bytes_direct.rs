//! CONTRACT-261 — Non-Wasmtime virtual path byte read/write tests (`cap-fs`).
//!
//! Verifies `read_virtual_bytes`, `write_virtual_bytes`, `mkdir_virtual`,
//! `list_virtual`, `scan_virtual`, and `delete_virtual` execute directly with
//! zero `wasmtime::component::Val` imports while preserving `.meta.yaml`
//! commits, territory confinement, and `FsEvent` emission.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use advance_runtime::host_registry::{HostCallContext, InMemoryHostRegistry};
use advance_shared_types::agent_tree::{
    AgentId, AgentKind, AgentNode, AgentStatus, AgentTreeReader, AgentTreeSnapshot,
    AgentTreeSnapshotData, Capability,
};
use advance_shared_types::event::Event;
use advance_shared_types::traits::EventBusEmit;
use cap_fs::{
    read_virtual_bytes, register_agent_fs_default, write_virtual_bytes, DefaultVirtualPathResolver,
    FsError, MetaSchemaLoader,
};

struct RecordingBus {
    events: Mutex<Vec<Event>>,
}

impl RecordingBus {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn event_types(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.event_type.clone())
            .collect()
    }
}

impl EventBusEmit for RecordingBus {
    fn emit(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
}

struct SingleAgentTree {
    id: AgentId,
    ws: PathBuf,
}

impl AgentTreeReader for SingleAgentTree {
    fn parent_of(&self, _agent_id: &str) -> Option<String> {
        None
    }
    fn children_of(&self, _agent_id: &str) -> Vec<String> {
        Vec::new()
    }
    fn siblings_of(&self, _agent_id: &str) -> Vec<String> {
        Vec::new()
    }
    fn agent_exists(&self, agent_id: &str) -> bool {
        self.id.0 == agent_id
    }
    fn agent_kind(&self, agent_id: &str) -> Option<AgentKind> {
        (self.id.0 == agent_id).then_some(AgentKind::Root)
    }
    fn capabilities(&self, _agent_id: &str) -> Vec<Capability> {
        Vec::new()
    }
}

impl AgentTreeSnapshot for SingleAgentTree {
    fn snapshot(&self) -> AgentTreeSnapshotData {
        let id = self.id.clone();
        AgentTreeSnapshotData {
            nodes: vec![AgentNode {
                id: id.clone(),
                kind: AgentKind::Root,
                parent: None,
                workspace_path: self.ws.clone(),
                capabilities: Vec::new(),
                template_ref: None,
                status: AgentStatus::Active,
            }],
            parent_of: HashMap::from([(id.clone(), None)]),
            children_of: HashMap::from([(id.clone(), Vec::new())]),
            peer_slug_map: HashMap::new(),
            handles: HashMap::from([(id.clone(), id.0.clone())]),
            revision: 1,
        }
    }
}

fn make_ctx(function: &str) -> HostCallContext {
    HostCallContext {
        agent_id: "root".into(),
        trace_id: "tr-direct-bytes".into(),
        turn_id: None,
        transcript_scope: None,
        capability: "fs".into(),
        function: format!("advance:runtime/agent-fs@0.1.0::{function}"),
        run_id: None,
        iteration: None,
    }
}

#[tokio::test]
async fn read_and_write_virtual_bytes_roundtrip_without_wasmtime_val() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().canonicalize().expect("canonical ws");
    let tree = Arc::new(SingleAgentTree {
        id: AgentId("root".into()),
        ws: ws.clone(),
    });
    let resolver = Arc::new(DefaultVirtualPathResolver::new(ws.clone(), tree));
    let bus = Arc::new(RecordingBus::new());
    let schema = Arc::new(MetaSchemaLoader::new_with_default(
        ws.join(".agent/meta-schema.yaml"),
    ));
    let reg = InMemoryHostRegistry::new();
    let direct = register_agent_fs_default(
        &reg,
        resolver,
        Arc::clone(&bus) as Arc<dyn EventBusEmit>,
        schema,
        None,
    );

    direct
        .mkdir
        .mkdir_virtual(&make_ctx("mkdir"), "pack-plugin")
        .await
        .expect("mkdir pack-plugin");

    let payload = br#"{"rows":[{"id":"r1","title":"hello"}]}"#;
    write_virtual_bytes(
        &direct.write,
        &make_ctx("write"),
        "pack-plugin/demo.json",
        payload,
    )
    .await
    .expect("write_virtual_bytes");

    assert!(ws.join("pack-plugin/.meta.yaml").is_file());
    let read_back = read_virtual_bytes(&direct.read, &make_ctx("read"), "pack-plugin/demo.json")
        .await
        .expect("read_virtual_bytes");
    assert_eq!(read_back, payload);

    let listed = direct
        .list
        .list_virtual(&make_ctx("list"), "pack-plugin")
        .await
        .expect("list_virtual");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "demo.json");

    let scanned = direct
        .scan
        .scan_virtual(&make_ctx("scan"), "pack-plugin")
        .await
        .expect("scan_virtual");
    assert_eq!(scanned.children.len(), 1);
    assert_eq!(scanned.children[0].name, "demo.json");

    // Path traversal & hidden control directory remain fail-closed.
    assert!(matches!(
        read_virtual_bytes(&direct.read, &make_ctx("read"), "../escape.txt").await,
        Err(FsError::InvalidPath(_))
    ));
    assert!(matches!(
        read_virtual_bytes(
            &direct.read,
            &make_ctx("read"),
            ".advance/runtime-config.yaml"
        )
        .await,
        Err(FsError::NotFound(_))
    ));

    direct
        .delete
        .delete_virtual(&make_ctx("delete"), "pack-plugin/demo.json")
        .await
        .expect("delete_virtual");
    assert!(matches!(
        read_virtual_bytes(&direct.read, &make_ctx("read"), "pack-plugin/demo.json").await,
        Err(FsError::NotFound(_))
    ));

    let events = bus.event_types();
    assert!(events.contains(&"fs.mkdir".to_string()));
    assert!(events.contains(&"fs.write".to_string()));
    assert!(events.contains(&"fs.read".to_string()));
    assert!(events.contains(&"fs.list".to_string()));
    assert!(events.contains(&"fs.scan".to_string()));
    assert!(events.contains(&"fs.delete".to_string()));
}
