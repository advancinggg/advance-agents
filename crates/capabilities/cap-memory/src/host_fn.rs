//! `register_agent_memory` — host-fn registration entry point for the
//! `agent-memory` WIT interface. Mirrors the cap-fs `register_agent_fs`
//! precedent (`crates/capabilities/cap-fs/src/host_fn.rs`).
//!
//! Registers 5 `HostFunctionSpec`s under capability `"memory"` and namespace
//! `"advance:runtime/agent-memory@0.1.0"`. The same `Arc<MemoryStore>` is shared
//! across the 5 handlers, AND should be shared with the post-processor's
//! `Components.store` so the WIT-side reads see the writes the post-processor
//! made (see `Components::register_agent_memory` in `post_processor.rs`).

use std::sync::Arc;

use advance_runtime::host_registry::{HostFunctionSpec, HostRegistry};
use advance_shared_types::traits::{EventBusEmit, RememberContentPolicy};

use crate::l6::cursor::L6CursorStore;
use crate::rollback::{MemoryGitRestore, RollbackPorts};
use crate::store::MemoryStore;
use crate::wit_impl::{
    CompleteTaskHandler, ForgetHandler, RecallAtHandler, RecallHandler, RememberHandler,
    RollbackMemoryHandler,
};

pub const CAPABILITY: &str = "memory";
pub const NAMESPACE: &str = "advance:runtime/agent-memory@0.1.0";

/// Direct non-Wasmtime handles for model-facing memory operations.
#[derive(Clone)]
pub struct DirectMemoryHandlers {
    pub remember: Arc<RememberHandler>,
    pub recall: Arc<RecallHandler>,
    pub forget: Arc<ForgetHandler>,
    pub complete_task: Arc<CompleteTaskHandler>,
}

pub fn register_agent_memory(
    registry: &dyn HostRegistry,
    store: Arc<MemoryStore>,
    event_bus: Arc<dyn EventBusEmit + Send + Sync>,
    cursor_store: Arc<L6CursorStore>,
) -> DirectMemoryHandlers {
    register_agent_memory_with_git(registry, store, event_bus, cursor_store, None)
}

pub fn register_agent_memory_with_git(
    registry: &dyn HostRegistry,
    store: Arc<MemoryStore>,
    event_bus: Arc<dyn EventBusEmit + Send + Sync>,
    cursor_store: Arc<L6CursorStore>,
    git_restore: Option<Arc<dyn MemoryGitRestore>>,
) -> DirectMemoryHandlers {
    register_agent_memory_with_git_and_policy(
        registry,
        store,
        event_bus,
        cursor_store,
        git_restore,
        None,
    )
}

pub fn register_agent_memory_with_git_and_policy(
    registry: &dyn HostRegistry,
    store: Arc<MemoryStore>,
    event_bus: Arc<dyn EventBusEmit + Send + Sync>,
    cursor_store: Arc<L6CursorStore>,
    git_restore: Option<Arc<dyn MemoryGitRestore>>,
    policy: Option<Arc<dyn RememberContentPolicy>>,
) -> DirectMemoryHandlers {
    register_agent_memory_with_rollback(
        registry,
        store,
        event_bus,
        cursor_store,
        RollbackPorts {
            git: git_restore,
            l6: None,
        },
        policy,
    )
}

/// The registration the composition root makes: [`register_agent_memory_with_git_and_policy`]
/// with everything rollback-memory works with (PRD §11.6) — history, and the agent's L6 run,
/// which it stops before it restores.
pub fn register_agent_memory_with_rollback(
    registry: &dyn HostRegistry,
    store: Arc<MemoryStore>,
    event_bus: Arc<dyn EventBusEmit + Send + Sync>,
    cursor_store: Arc<L6CursorStore>,
    rollback: RollbackPorts,
    policy: Option<Arc<dyn RememberContentPolicy>>,
) -> DirectMemoryHandlers {
    let cap = CAPABILITY.to_string();
    let ns = NAMESPACE.to_string();

    let remember_handler = Arc::new(RememberHandler::with_policy(
        store.clone(),
        event_bus.clone(),
        policy,
    ));
    let recall_handler = Arc::new(RecallHandler::new(store.clone(), event_bus.clone()));
    let forget_handler = Arc::new(ForgetHandler::new(store.clone(), event_bus.clone()));
    let complete_task_handler = Arc::new(CompleteTaskHandler::new(cursor_store.clone()));

    registry.register(HostFunctionSpec {
        capability: cap.clone(),
        namespace: ns.clone(),
        name: "remember".into(),
        idempotent: false,
        handler: Arc::clone(&remember_handler) as _,
    });
    registry.register(HostFunctionSpec {
        capability: cap.clone(),
        namespace: ns.clone(),
        name: "recall".into(),
        idempotent: true,
        handler: Arc::clone(&recall_handler) as _,
    });
    registry.register(HostFunctionSpec {
        capability: cap.clone(),
        namespace: ns.clone(),
        name: "forget".into(),
        idempotent: false,
        handler: Arc::clone(&forget_handler) as _,
    });
    registry.register(HostFunctionSpec {
        capability: cap.clone(),
        namespace: ns.clone(),
        name: "recall-at".into(),
        idempotent: true,
        handler: Arc::new(RecallAtHandler::new(store.clone(), event_bus.clone())),
    });
    registry.register(HostFunctionSpec {
        capability: cap.clone(),
        namespace: ns.clone(),
        name: "rollback-memory".into(),
        idempotent: false,
        handler: Arc::new(RollbackMemoryHandler::with_ports(
            store,
            event_bus,
            cursor_store,
            rollback,
        )),
    });
    registry.register(HostFunctionSpec {
        capability: cap,
        namespace: ns,
        name: "complete-task".into(),
        idempotent: true,
        handler: Arc::clone(&complete_task_handler) as _,
    });

    DirectMemoryHandlers {
        remember: remember_handler,
        recall: recall_handler,
        forget: forget_handler,
        complete_task: complete_task_handler,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NoopEventBus;
    use advance_runtime::host_registry::InMemoryHostRegistry;

    #[test]
    fn register_6_specs() {
        let reg = InMemoryHostRegistry::new();
        let store = Arc::new(MemoryStore::new());
        register_agent_memory(
            &reg,
            store,
            Arc::new(NoopEventBus),
            Arc::new(L6CursorStore::new()),
        );
        let specs = reg.lookup(CAPABILITY);
        assert_eq!(specs.len(), 6);
        let names: std::collections::HashSet<_> = specs.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains("remember"));
        assert!(names.contains("recall"));
        assert!(names.contains("forget"));
        assert!(names.contains("recall-at"));
        assert!(names.contains("rollback-memory"));
        assert!(names.contains("complete-task"));
        for s in &specs {
            assert_eq!(s.capability, CAPABILITY);
            assert_eq!(s.namespace, NAMESPACE);
        }
    }

    #[test]
    fn idempotent_flags() {
        let reg = InMemoryHostRegistry::new();
        let store = Arc::new(MemoryStore::new());
        register_agent_memory(
            &reg,
            store,
            Arc::new(NoopEventBus),
            Arc::new(L6CursorStore::new()),
        );
        let specs = reg.lookup(CAPABILITY);
        for s in specs {
            let expected = matches!(s.name.as_str(), "recall" | "recall-at" | "complete-task");
            assert_eq!(s.idempotent, expected, "idempotent for {}", s.name);
        }
    }
}
