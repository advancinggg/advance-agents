//! Wave-20 security lane (MODULE-012-AC-10): the production `SensitiveParamsSource`
//! for the MODULE-019 EventBus `sensitive_params` redaction seam.
//!
//! [`RegistrySensitiveParamsSource`] holds an in-memory snapshot
//! (`agent_id → param-name set`) built from the M014 [`ComponentRegistry`] at
//! boot. `names_for` is an O(1) map lookup on the emit hot path (no SQLite read).
//!
//! CONTRACT-217 v0.2 carries the declaration through the M005 WIT boundary. The
//! CLI seeds this source from durable registry rows at boot and publishes a new
//! declaration only after scheduler admission succeeds, so no daemon restart is
//! needed before EventBus observes it.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, RwLock};

use advance_event_bus::SensitiveParamsSource;
use advance_scheduler::execution_reconciler::SensitiveParamsUpdateSink;
use advance_scheduler::registry::{ComponentRegistry, RegistryError};

/// Open the lifecycle registry inside a symlink-confined `.triggers` root.
/// This is the single pre-EventBus open used by CONTRACT-217 composition.
pub async fn open_component_registry(workspace: &Path) -> Result<Arc<ComponentRegistry>, String> {
    let canonical_workspace = tokio::fs::canonicalize(workspace)
        .await
        .map_err(|error| format!("canonicalize workspace: {error}"))?;
    let triggers = workspace.join(".triggers");
    if let Ok(metadata) = tokio::fs::symlink_metadata(&triggers).await {
        if metadata.file_type().is_symlink() {
            return Err(".triggers is a symlink".to_owned());
        }
    }
    tokio::fs::create_dir_all(&triggers)
        .await
        .map_err(|error| format!("create .triggers: {error}"))?;
    let canonical_triggers = tokio::fs::canonicalize(&triggers)
        .await
        .map_err(|error| format!("canonicalize .triggers: {error}"))?;
    if !canonical_triggers.starts_with(&canonical_workspace) {
        return Err(".triggers escapes the workspace".to_owned());
    }
    ComponentRegistry::open_in(&canonical_triggers, "components.db")
        .await
        .map(Arc::new)
        .map_err(|error| format!("open component registry: {error}"))
}

#[derive(Default)]
struct SensitiveParamsInner {
    components: HashMap<String, HashSet<String>>,
    executions: HashMap<String, HashSet<String>>,
    effective: HashMap<String, Arc<HashSet<String>>>,
}

impl SensitiveParamsInner {
    fn recompute_for(&mut self, id: &str) {
        let mut union = HashSet::new();
        if let Some(comp) = self.components.get(id) {
            union.extend(comp.iter().cloned());
        }
        if let Some(exec) = self.executions.get(id) {
            union.extend(exec.iter().cloned());
        }
        if union.is_empty() {
            self.effective.remove(id);
        } else {
            self.effective.insert(id.to_owned(), Arc::new(union));
        }
    }
}

/// In-memory `sensitive_params` source keyed by emitting `agent_id` (legacy component id OR
/// owning Agent UUID for Phase-2 `ExecutionSpec.sensitive_params` unions).
pub struct RegistrySensitiveParamsSource {
    inner: RwLock<SensitiveParamsInner>,
}

impl RegistrySensitiveParamsSource {
    /// Build from a `agent_id → param-names` snapshot (e.g. the value returned by
    /// [`ComponentRegistry::sensitive_params_snapshot`]). Empty per-component
    /// lists are dropped (they would redact nothing).
    pub fn from_map(snapshot: HashMap<String, Vec<String>>) -> Self {
        let mut inner = SensitiveParamsInner::default();
        for (id, names) in snapshot {
            let set: HashSet<String> = names.into_iter().filter(|n| !n.is_empty()).collect();
            if !set.is_empty() {
                inner.effective.insert(id.clone(), Arc::new(set.clone()));
                inner.components.insert(id, set);
            }
        }
        Self {
            inner: RwLock::new(inner),
        }
    }

    /// An empty source — redacts nothing until boot hydration or a committed v0.2 submit.
    pub fn empty() -> Self {
        Self {
            inner: RwLock::new(SensitiveParamsInner::default()),
        }
    }

    /// Publish a just-committed CONTRACT-217 declaration to the EventBus hot
    /// path. The scheduler bridge calls this only after durable admission.
    pub fn publish_component(&self, id: String, names: Vec<String>) {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let set: HashSet<String> = names.into_iter().filter(|n| !n.is_empty()).collect();
        if set.is_empty() {
            inner.components.remove(&id);
        } else {
            inner.components.insert(id.clone(), set);
        }
        inner.recompute_for(&id);
    }

    pub fn remove_component(&self, id: &str) {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        inner.components.remove(id);
        inner.recompute_for(id);
    }

    /// Publish the union of `ExecutionSpec.sensitive_params` owned by `owner_agent_id`
    /// (`CONTRACT-261` C219 continuity with zero `OBSERVATION_SCHEMA_FINGERPRINT` churn).
    pub fn publish_execution_union(&self, owner_agent_id: String, names: Vec<String>) {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let set: HashSet<String> = names.into_iter().filter(|n| !n.is_empty()).collect();
        if set.is_empty() {
            inner.executions.remove(&owner_agent_id);
        } else {
            inner.executions.insert(owner_agent_id.clone(), set);
        }
        inner.recompute_for(&owner_agent_id);
    }

    /// Bulk-hydrate per-owner execution sensitive-parameter unions at boot.
    pub fn hydrate_execution_unions(&self, snapshot: HashMap<String, Vec<String>>) {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        for (owner, names) in snapshot {
            let set: HashSet<String> = names.into_iter().filter(|n| !n.is_empty()).collect();
            if set.is_empty() {
                inner.executions.remove(&owner);
            } else {
                inner.executions.insert(owner.clone(), set);
            }
            inner.recompute_for(&owner);
        }
    }

    /// Read the durable declarations used to hydrate the production hot path.
    pub async fn from_registry(registry: &ComponentRegistry) -> Result<Self, RegistryError> {
        Ok(Self::from_map(registry.sensitive_params_snapshot().await?))
    }
}

impl SensitiveParamsSource for RegistrySensitiveParamsSource {
    fn names_for(&self, agent_id: &str) -> Option<Arc<HashSet<String>>> {
        self.inner
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .effective
            .get(agent_id)
            .cloned()
    }
}

impl SensitiveParamsUpdateSink for RegistrySensitiveParamsSource {
    fn update_agent_sensitive_params(&self, owner_agent_id: &str, union_names: Vec<String>) {
        self.publish_execution_union(owner_agent_id.to_owned(), union_names);
    }
}

/// Best-effort production wiring: build a [`SensitiveParamsSource`] from the
/// daemon's component registry at `<workspace>/.triggers/components.db`.
///
/// Reads an EXISTING registry only — it never CREATES the db (start.rs owns
/// registry creation/migration); a missing or unreadable registry yields an
/// empty source so boot never fails on this defense-in-depth seam. Normal
/// lifecycle-enabled composition uses [`open_component_registry`] instead and
/// treats registry/open errors as boot failures.
pub async fn build_sensitive_params_source(workspace: &Path) -> Arc<RegistrySensitiveParamsSource> {
    let triggers = workspace.join(".triggers");
    let db = triggers.join("components.db");
    if tokio::fs::try_exists(&db).await.unwrap_or(false) {
        if let Ok(reg) = ComponentRegistry::open_in(&triggers, "components.db").await {
            if let Ok(src) = RegistrySensitiveParamsSource::from_registry(&reg).await {
                return Arc::new(src);
            }
        }
    }
    Arc::new(RegistrySensitiveParamsSource::empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_map_lookup_and_empty_filter() {
        let mut snap = HashMap::new();
        snap.insert("comp-a".to_string(), vec!["api_key".to_string()]);
        snap.insert("comp-empty".to_string(), Vec::new()); // dropped
        let src = RegistrySensitiveParamsSource::from_map(snap);
        let names = src.names_for("comp-a").expect("comp-a present");
        assert!(names.contains("api_key"));
        assert!(src.names_for("comp-empty").is_none(), "empty list dropped");
        assert!(src.names_for("unknown").is_none());
    }

    #[test]
    fn empty_source_redacts_nothing() {
        let src = RegistrySensitiveParamsSource::empty();
        assert!(src.names_for("anything").is_none());
    }

    #[test]
    fn dynamic_publish_and_remove_are_visible_without_restart() {
        let src = RegistrySensitiveParamsSource::empty();
        src.publish_component("comp-live".to_owned(), vec!["api_key".to_owned()]);
        assert!(src
            .names_for("comp-live")
            .expect("published declaration")
            .contains("api_key"));
        src.remove_component("comp-live");
        assert!(src.names_for("comp-live").is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn from_registry_reads_declared_sensitive_params() {
        use crate::contract218_bootstrap::bootstrap_contract218;
        use advance_shared_types::contract218_previsible::AgentPublicationResult;
        use advance_shared_types::observation_identity::AgentObservationIdentityRegistrar;
        use advance_shared_types::test_support::previsible_ready_receipts;

        let tmp = tempfile::tempdir().unwrap();
        let reg = Arc::new(
            ComponentRegistry::open_in(tmp.path(), "components.db")
                .await
                .unwrap(),
        );
        let c218 = bootstrap_contract218(tmp.path(), Arc::clone(&reg))
            .await
            .unwrap();
        c218.provider
            .begin_agent_registration_with_sensitive_params(
                "register-comp-secretful",
                "comp-secretful",
                vec!["api_key".to_string(), "password".to_string()],
            )
            .unwrap();
        let activation = c218
            .provider
            .activate_agent_unpublished("register-comp-secretful")
            .unwrap();
        let ready = c218
            .ready_issuer
            .issue_ready_proof(
                &activation,
                previsible_ready_receipts(&c218.ready_issuer, &activation).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            c218.provider.publish_agent_activation(activation, ready),
            AgentPublicationResult::Published(_)
        ));
        let src = RegistrySensitiveParamsSource::from_registry(&reg)
            .await
            .unwrap();
        let names = src.names_for("comp-secretful").expect("present");
        assert!(names.contains("api_key") && names.contains("password"));
    }

    #[test]
    fn execution_sensitive_params_union_coexists_with_component_declarations() {
        let src = RegistrySensitiveParamsSource::empty();
        src.publish_component("agent-uuid-1".to_owned(), vec!["comp_secret".to_owned()]);
        src.update_agent_sensitive_params(
            "agent-uuid-1",
            vec!["webhook_token".to_owned(), "bearer_secret".to_owned()],
        );
        let union = src.names_for("agent-uuid-1").expect("union present");
        assert!(union.contains("comp_secret"));
        assert!(union.contains("webhook_token"));
        assert!(union.contains("bearer_secret"));

        // Clearing execution union preserves component declaration.
        src.update_agent_sensitive_params("agent-uuid-1", Vec::new());
        let after = src.names_for("agent-uuid-1").expect("comp still present");
        assert!(after.contains("comp_secret"));
        assert!(!after.contains("webhook_token"));
    }
}
