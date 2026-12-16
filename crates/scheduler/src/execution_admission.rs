//! Orthogonal 4-Axis Execution Admission Gate (`CONTRACT-260`).
//!
//! Enforces compile-and-admission invariants before any quota slot, YAML file, or SQLite row
//! is written:
//!   1. Reject `Lifecycle::Persistent + Target::Behavior`.
//!   2. Reject periodic/continuous `Trigger` (`Interval`, `Cron`, `Event { cardinality: Continuous }`,
//!      or `AnyOf` containing one) + `Lifecycle::Persistent`.
//!   3. Reject `Environment::Native` unless `Target::Behavior` or referencing a compiled-in
//!      first-party `Callable` or `NativeServiceRegistry` ID.
//!   4. Reject `Environment::OsSandbox` when `ProcessPolicy::Forbid` (`SpawnSite::OsSandboxProgram`).
//!   5. Enforce `SubmitSubsetGate` (`requested_capabilities ⊆ owner_agent.capabilities` and
//!      `requested_grants ⊆ owner_agent.active_grants`).
//!   6. Enforce `owner_device_id` split-brain fencing when `<agent_ws>` or the spec carries an
//!      `owner_device_id` mismatching the local host device ID.
//!   7. Validate 5-field + IANA TZ Cron, EventBus whitelist (excluding internal runtime-churn
//!      topics), workspace-relative `FileWatch`/`output_dir`/`cwd_rel` confinement, and Webhook
//!      `secret_ref` hygiene (zero plaintext secrets).

use std::path::{Component, Path};
use std::sync::Arc;

use advance_shared_types::agent_tree::Capability;
use advance_shared_types::execution::{
    Environment, EventSource, ExecutionSpec, Lifecycle, ProgramEntrypoint, Target, TimeTrigger,
    Trigger, MAX_DELAY_MS, MAX_EXECUTION_ANY_OF_WIDTH, MAX_EXECUTION_TRIGGER_DEPTH,
    MAX_RECURRING_INTERVAL_MS, MIN_RECURRING_INTERVAL_MS,
};
use advance_shared_types::process_policy::{ProcessPolicy, SpawnSite};

use crate::execution_cron::ParsedCron;
use crate::trigger_bus::is_event_whitelisted;
use crate::types::{SpawnError, MAX_DEBOUNCE_MS, MAX_EVENT_TYPE_LEN};

/// Capability-subset authority check port (`requested ⊆ owner_agent.active_grants`).
pub trait SubmitSubsetGate: Send + Sync {
    /// Returns `Err(SpawnError::SubsetViolation)` when `requested` is not covered by
    /// `submitter`'s active grant set.
    fn check(&self, submitter: &str, requested: &[Capability]) -> Result<(), SpawnError>;
}

/// Default per-agent execution ceiling.
pub const DEFAULT_MAX_EXECUTIONS_PER_AGENT: usize = 32;

/// Minimum inter-fire floor for file-watch debounce (`100ms`).
pub const MIN_FILE_WATCH_DEBOUNCE_MS: u32 = 100;

/// Controller capabilities forbidden on `Target::Program` workers (`REQ-031`).
const PROGRAM_FORBIDDEN_CAPS: &[&str] = &[
    "lifecycle.spawn-child",
    "lifecycle.spawn-sub",
    "lifecycle.submit-decomposition",
];

/// Lookup port for compiled-in first-party `Callable`s and `NativeService` IDs eligible for
/// `Environment::Native` program execution.
pub trait FirstPartyNativeCatalog: Send + Sync {
    fn is_native_callable(&self, name: &str) -> bool;
    fn is_native_service(&self, service_id: &str) -> bool;
}

/// Default fail-closed catalog (empty unless populated by the host composition root).
#[derive(Default)]
pub struct StaticNativeCatalog {
    pub callables: std::collections::HashSet<String>,
    pub services: std::collections::HashSet<String>,
}

impl StaticNativeCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_callables<I, S>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.callables.extend(items.into_iter().map(Into::into));
        self
    }

    pub fn with_services<I, S>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.services.extend(items.into_iter().map(Into::into));
        self
    }
}

impl FirstPartyNativeCatalog for StaticNativeCatalog {
    fn is_native_callable(&self, name: &str) -> bool {
        self.callables.contains(name)
    }

    fn is_native_service(&self, service_id: &str) -> bool {
        self.services.contains(service_id)
    }
}

/// L0 capability + L1 active-grant subset checker for Agent-owned executions.
pub trait ExecutionAuthorityGate: Send + Sync {
    /// Verify `requested_capabilities ⊆ owner_agent.capabilities` AND
    /// `requested_grants ⊆ owner_agent.active_grants`.
    fn check_authority(
        &self,
        owner_agent_id: &str,
        requested_capabilities: &[Capability],
        requested_grants: &[Capability],
    ) -> Result<(), SpawnError>;
}

/// Bridges an existing [`SubmitSubsetGate`] onto [`ExecutionAuthorityGate`], checking both
/// `capabilities` and `requested_grants` against the owning Agent's authority.
pub struct SubsetGateAuthorityAdapter {
    gate: Arc<dyn SubmitSubsetGate>,
}

impl SubsetGateAuthorityAdapter {
    pub fn new(gate: Arc<dyn SubmitSubsetGate>) -> Self {
        Self { gate }
    }
}

impl ExecutionAuthorityGate for SubsetGateAuthorityAdapter {
    fn check_authority(
        &self,
        owner_agent_id: &str,
        requested_capabilities: &[Capability],
        requested_grants: &[Capability],
    ) -> Result<(), SpawnError> {
        if !requested_capabilities.is_empty() {
            self.gate.check(owner_agent_id, requested_capabilities)?;
        }
        if !requested_grants.is_empty() {
            self.gate.check(owner_agent_id, requested_grants)?;
        }
        Ok(())
    }
}

/// Admission engine enforcing all `CONTRACT-260` 4-axis orthogonal invariants.
pub struct ExecutionAdmissionEngine {
    process_policy: ProcessPolicy,
    native_catalog: Arc<dyn FirstPartyNativeCatalog>,
    authority_gate: Option<Arc<dyn ExecutionAuthorityGate>>,
    local_device_id: Option<String>,
    max_executions_per_agent: usize,
}

impl Default for ExecutionAdmissionEngine {
    fn default() -> Self {
        Self {
            process_policy: ProcessPolicy::Allow,
            native_catalog: Arc::new(StaticNativeCatalog::default()),
            authority_gate: None,
            local_device_id: None,
            max_executions_per_agent: DEFAULT_MAX_EXECUTIONS_PER_AGENT,
        }
    }
}

impl ExecutionAdmissionEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_process_policy(mut self, policy: ProcessPolicy) -> Self {
        self.process_policy = policy;
        self
    }

    pub fn with_native_catalog(mut self, catalog: Arc<dyn FirstPartyNativeCatalog>) -> Self {
        self.native_catalog = catalog;
        self
    }

    pub fn with_authority_gate(mut self, gate: Arc<dyn ExecutionAuthorityGate>) -> Self {
        self.authority_gate = Some(gate);
        self
    }

    pub fn with_subset_gate(mut self, gate: Arc<dyn SubmitSubsetGate>) -> Self {
        self.authority_gate = Some(Arc::new(SubsetGateAuthorityAdapter::new(gate)));
        self
    }

    pub fn with_local_device_id(mut self, device_id: impl Into<String>) -> Self {
        self.local_device_id = Some(device_id.into());
        self
    }

    pub fn with_max_executions_per_agent(mut self, max: usize) -> Self {
        self.max_executions_per_agent = max;
        self
    }

    pub fn process_policy(&self) -> ProcessPolicy {
        self.process_policy
    }

    pub fn local_device_id(&self) -> Option<&str> {
        self.local_device_id.as_deref()
    }

    pub fn max_executions_per_agent(&self) -> usize {
        self.max_executions_per_agent
    }

    /// Check whether `workspace_owner_device_id` or `spec.owner_device_id` mismatches this host's
    /// `local_device_id`. Returns `Err(SpawnError::InvalidConfig)` when fenced off.
    pub fn check_device_fence(
        &self,
        spec: &ExecutionSpec,
        workspace_owner_device_id: Option<&str>,
    ) -> Result<(), SpawnError> {
        let Some(local_id) = self.local_device_id.as_deref() else {
            return Ok(());
        };
        if let Some(ws_owner) = workspace_owner_device_id.filter(|s| !s.is_empty()) {
            if ws_owner != local_id {
                return Err(SpawnError::InvalidConfig(format!(
                    "owner_device_id fence mismatch: workspace owned by {ws_owner:?}, local host is {local_id:?}"
                )));
            }
        }
        if let Some(spec_owner) = spec.owner_device_id.as_deref().filter(|s| !s.is_empty()) {
            if spec_owner != local_id {
                return Err(SpawnError::InvalidConfig(format!(
                    "owner_device_id fence mismatch: execution owned by {spec_owner:?}, local host is {local_id:?}"
                )));
            }
        }
        Ok(())
    }

    /// Validate an [`ExecutionSpec`] and compute its initial `expected_next_fire_at_ms`
    /// (for `Time` triggers when `spec.enabled` is true).
    pub fn validate(
        &self,
        spec: &ExecutionSpec,
        agent_workspace: Option<&Path>,
        workspace_owner_device_id: Option<&str>,
        current_agent_execution_count: usize,
        now_ms: i64,
    ) -> Result<Option<i64>, SpawnError> {
        if !spec.id.is_valid() {
            return Err(SpawnError::InvalidConfig(format!(
                "invalid execution id {:?} (expected ^[A-Za-z0-9_-]{{1,128}}$)",
                spec.id.0
            )));
        }
        if spec.owner_agent_id.trim().is_empty() || spec.owner_agent_id.len() > 128 {
            return Err(SpawnError::InvalidConfig(
                "owner_agent_id must be non-empty and <= 128 bytes".into(),
            ));
        }

        // Split-brain owner_device_id fencing.
        self.check_device_fence(spec, workspace_owner_device_id)?;

        // Quota gate.
        if current_agent_execution_count >= self.max_executions_per_agent {
            return Err(SpawnError::ResourceLimit(format!(
                "agent {:?} reached max_executions_per_agent ({})",
                spec.owner_agent_id, self.max_executions_per_agent
            )));
        }

        // Rule 1: Reject `Lifecycle::Persistent + Target::Behavior`.
        if matches!(
            (&spec.lifecycle, &spec.target),
            (Lifecycle::Persistent { .. }, Target::Behavior { .. })
        ) {
            return Err(SpawnError::InvalidConfig(
                "invalid orthogonal combination: Lifecycle::Persistent cannot target Target::Behavior"
                    .into(),
            ));
        }

        // Rule 2: Reject periodic/continuous Trigger + Lifecycle::Persistent.
        if spec.is_persistent() && spec.trigger.is_periodic_or_continuous() {
            return Err(SpawnError::InvalidConfig(
                "invalid orthogonal combination: Lifecycle::Persistent requires a single-start trigger (Startup, Manual, Immediate, one-shot Time, or Event with cardinality=once)"
                    .into(),
            ));
        }

        // Rule 3 & 4: Environment × Target/Entrypoint & ProcessPolicy::Forbid check.
        match (&spec.target, spec.environment) {
            (Target::Behavior { prompt, .. }, env) => {
                if prompt.trim().is_empty() {
                    return Err(SpawnError::InvalidConfig(
                        "Target::Behavior prompt must be non-empty".into(),
                    ));
                }
                if env == Environment::OsSandbox {
                    return Err(SpawnError::InvalidConfig(
                        "Target::Behavior only supports Environment::Native or Environment::Wasm"
                            .into(),
                    ));
                }
            }
            (
                Target::Program {
                    entrypoint,
                    output_dir,
                },
                env,
            ) => {
                if let Some(dir) = output_dir {
                    validate_workspace_rel_path(dir, agent_workspace, "output_dir")?;
                }
                for cap in spec.capabilities.iter().chain(spec.requested_grants.iter()) {
                    if PROGRAM_FORBIDDEN_CAPS.contains(&cap.id.as_str()) {
                        return Err(SpawnError::CapabilityDenied(format!(
                            "Target::Program cannot request controller capability {:?}",
                            cap.id.as_str()
                        )));
                    }
                }
                match entrypoint {
                    ProgramEntrypoint::Callable { name, .. } => {
                        if name.trim().is_empty() {
                            return Err(SpawnError::InvalidConfig(
                                "ProgramEntrypoint::Callable name must be non-empty".into(),
                            ));
                        }
                        if spec.is_persistent() {
                            return Err(SpawnError::InvalidConfig(
                                "ProgramEntrypoint::Callable requires Lifecycle::OneShot".into(),
                            ));
                        }
                        match env {
                            Environment::Native => {
                                if !self.native_catalog.is_native_callable(name) {
                                    return Err(SpawnError::CapabilityDenied(format!(
                                        "Environment::Native rejected: callable {name:?} is not a compiled-in first-party native callable"
                                    )));
                                }
                            }
                            Environment::Wasm => {}
                            Environment::OsSandbox => {
                                if let Err(pf) =
                                    self.process_policy.check(SpawnSite::OsSandboxProgram)
                                {
                                    return Err(SpawnError::CapabilityDenied(pf.to_string()));
                                }
                            }
                        }
                    }
                    ProgramEntrypoint::NativeService { service_id, .. } => {
                        if env != Environment::Native {
                            return Err(SpawnError::InvalidConfig(
                                "ProgramEntrypoint::NativeService requires Environment::Native"
                                    .into(),
                            ));
                        }
                        if !self.native_catalog.is_native_service(service_id) {
                            return Err(SpawnError::CapabilityDenied(format!(
                                "Environment::Native rejected: service_id {service_id:?} is not in compiled-in NativeServiceRegistry"
                            )));
                        }
                    }
                    ProgramEntrypoint::WasmProgram { program_ref, .. } => {
                        if program_ref.trim().is_empty() {
                            return Err(SpawnError::InvalidConfig(
                                "ProgramEntrypoint::WasmProgram program_ref must be non-empty"
                                    .into(),
                            ));
                        }
                        if env != Environment::Wasm {
                            return Err(SpawnError::InvalidConfig(
                                "ProgramEntrypoint::WasmProgram requires Environment::Wasm".into(),
                            ));
                        }
                    }
                    ProgramEntrypoint::OsProcess {
                        command,
                        cwd_rel,
                        env_secret_refs,
                        ..
                    } => {
                        if env != Environment::OsSandbox {
                            return Err(SpawnError::InvalidConfig(
                                "ProgramEntrypoint::OsProcess requires Environment::OsSandbox"
                                    .into(),
                            ));
                        }
                        if let Err(pf) = self.process_policy.check(SpawnSite::OsSandboxProgram) {
                            return Err(SpawnError::CapabilityDenied(pf.to_string()));
                        }
                        if command.trim().is_empty() {
                            return Err(SpawnError::InvalidConfig(
                                "ProgramEntrypoint::OsProcess command must be non-empty".into(),
                            ));
                        }
                        if let Some(cwd) = cwd_rel {
                            validate_workspace_rel_path(cwd, agent_workspace, "cwd_rel")?;
                        }
                        for binding in env_secret_refs {
                            if binding.env_name.trim().is_empty()
                                || binding.env_name.contains('=')
                                || binding.secret_ref.trim().is_empty()
                            {
                                return Err(SpawnError::InvalidConfig(
                                    "OsProcess env_secret_refs requires valid env_name and non-empty secret_ref".into(),
                                ));
                            }
                        }
                    }
                }
            }
        }

        // Rule 5: SubmitSubsetGate (requested_capabilities ⊆ owner_agent.capabilities and
        // requested_grants ⊆ owner_agent.active_grants).
        if let Some(ref gate) = self.authority_gate {
            gate.check_authority(
                &spec.owner_agent_id,
                &spec.capabilities,
                &spec.requested_grants,
            )?;
        }

        // Rule 6: Validate Trigger tree & compute initial next_fire_at_ms.
        let next_fire = validate_trigger(&spec.trigger, agent_workspace, 0, now_ms)?;
        Ok(if spec.enabled { next_fire } else { None })
    }
}

/// Compute the next expected fire timestamp in epoch milliseconds for a validated [`Trigger`].
pub fn compute_next_fire_ms(trigger: &Trigger, now_ms: i64) -> Option<i64> {
    match trigger {
        Trigger::Immediate | Trigger::Manual | Trigger::Startup | Trigger::Event(_) => None,
        Trigger::Time(t) => match t {
            TimeTrigger::At { unix_ms, .. } => Some(*unix_ms),
            TimeTrigger::Delay { delay_ms } => Some(now_ms.saturating_add(*delay_ms as i64)),
            TimeTrigger::Interval { every_ms, .. } => Some(now_ms.saturating_add(*every_ms as i64)),
            TimeTrigger::Cron { expr, timezone, .. } => ParsedCron::parse(expr, timezone)
                .ok()
                .and_then(|c| c.next_fire_after_ms(now_ms)),
        },
        Trigger::AnyOf { triggers } => triggers
            .iter()
            .filter_map(|child| compute_next_fire_ms(child, now_ms))
            .min(),
    }
}

fn validate_trigger(
    trigger: &Trigger,
    agent_workspace: Option<&Path>,
    depth: usize,
    now_ms: i64,
) -> Result<Option<i64>, SpawnError> {
    if depth > MAX_EXECUTION_TRIGGER_DEPTH {
        return Err(SpawnError::InvalidConfig(format!(
            "Trigger::AnyOf nesting depth exceeds MAX_EXECUTION_TRIGGER_DEPTH ({MAX_EXECUTION_TRIGGER_DEPTH})"
        )));
    }

    match trigger {
        Trigger::Immediate | Trigger::Manual | Trigger::Startup => Ok(None),
        Trigger::Time(tt) => match tt {
            TimeTrigger::At { unix_ms, .. } => {
                if *unix_ms <= 0 {
                    return Err(SpawnError::InvalidConfig(
                        "TimeTrigger::At unix_ms must be > 0".into(),
                    ));
                }
                Ok(Some(*unix_ms))
            }
            TimeTrigger::Delay { delay_ms } => {
                if *delay_ms == 0 || *delay_ms > MAX_DELAY_MS {
                    return Err(SpawnError::InvalidConfig(format!(
                        "TimeTrigger::Delay delay_ms must be in 1..={MAX_DELAY_MS}"
                    )));
                }
                Ok(Some(now_ms.saturating_add(*delay_ms as i64)))
            }
            TimeTrigger::Interval {
                every_ms,
                jitter_ratio,
                ..
            } => {
                if *every_ms < MIN_RECURRING_INTERVAL_MS || *every_ms > MAX_RECURRING_INTERVAL_MS {
                    return Err(SpawnError::InvalidConfig(format!(
                        "TimeTrigger::Interval every_ms must be in {MIN_RECURRING_INTERVAL_MS}..={MAX_RECURRING_INTERVAL_MS}"
                    )));
                }
                validate_jitter(*jitter_ratio)?;
                Ok(Some(now_ms.saturating_add(*every_ms as i64)))
            }
            TimeTrigger::Cron {
                expr,
                timezone,
                jitter_ratio,
                ..
            } => {
                validate_jitter(*jitter_ratio)?;
                let parsed =
                    ParsedCron::parse(expr, timezone).map_err(SpawnError::InvalidConfig)?;
                let next = parsed.next_fire_after_ms(now_ms).ok_or_else(|| {
                    SpawnError::InvalidConfig(format!(
                        "TimeTrigger::Cron {expr:?} has no reachable future occurrence"
                    ))
                })?;
                Ok(Some(next))
            }
        },
        Trigger::Event(ev) => {
            match &ev.source {
                EventSource::MailboxMessage { .. } => {}
                EventSource::FileWatch {
                    paths,
                    glob,
                    debounce_ms,
                } => {
                    if *debounce_ms < MIN_FILE_WATCH_DEBOUNCE_MS || *debounce_ms > MAX_DEBOUNCE_MS {
                        return Err(SpawnError::InvalidConfig(format!(
                            "FileWatch debounce_ms must be in {MIN_FILE_WATCH_DEBOUNCE_MS}..={MAX_DEBOUNCE_MS}"
                        )));
                    }
                    for rel in paths {
                        validate_workspace_rel_path(rel, agent_workspace, "FileWatch.paths")?;
                    }
                    if let Some(pattern) = glob {
                        if pattern.is_empty() || pattern.len() > 256 {
                            return Err(SpawnError::InvalidConfig(
                                "FileWatch glob must be 1..=256 bytes".into(),
                            ));
                        }
                    }
                }
                EventSource::EventBus {
                    event_type,
                    debounce_ms,
                    ..
                } => {
                    if event_type.is_empty() || event_type.len() > MAX_EVENT_TYPE_LEN {
                        return Err(SpawnError::InvalidConfig(format!(
                            "EventBus event_type must be 1..={MAX_EVENT_TYPE_LEN} bytes"
                        )));
                    }
                    if !is_event_whitelisted(event_type) {
                        return Err(SpawnError::InvalidConfig(format!(
                            "EventBus event_type {event_type:?} is not whitelisted (internal runtime-churn topics are forbidden)"
                        )));
                    }
                    if let Some(d) = debounce_ms {
                        if *d > MAX_DEBOUNCE_MS {
                            return Err(SpawnError::InvalidConfig(format!(
                                "EventBus debounce_ms exceeds MAX_DEBOUNCE_MS ({MAX_DEBOUNCE_MS})"
                            )));
                        }
                    }
                }
                EventSource::Webhook {
                    path,
                    secret_ref,
                    debounce_ms,
                } => {
                    if let Some(p) = path {
                        if !is_valid_webhook_route_path(p) {
                            return Err(SpawnError::InvalidConfig(format!(
                                "invalid Webhook route path {p:?}"
                            )));
                        }
                    }
                    match secret_ref.as_deref() {
                        Some(sr) if is_valid_secret_ref_name(sr) => {}
                        _ => {
                            return Err(SpawnError::InvalidConfig(
                                "Webhook requires a valid cap-secrets `secret_ref` name (plaintext secrets are forbidden)".into(),
                            ));
                        }
                    }
                    if let Some(d) = debounce_ms {
                        if *d > MAX_DEBOUNCE_MS {
                            return Err(SpawnError::InvalidConfig(format!(
                                "Webhook debounce_ms exceeds MAX_DEBOUNCE_MS ({MAX_DEBOUNCE_MS})"
                            )));
                        }
                    }
                }
            }
            Ok(None)
        }
        Trigger::AnyOf { triggers } => {
            if triggers.is_empty() || triggers.len() > MAX_EXECUTION_ANY_OF_WIDTH {
                return Err(SpawnError::InvalidConfig(format!(
                    "Trigger::AnyOf must contain 1..={MAX_EXECUTION_ANY_OF_WIDTH} triggers"
                )));
            }
            let mut earliest: Option<i64> = None;
            for child in triggers {
                if let Some(t) = validate_trigger(child, agent_workspace, depth + 1, now_ms)? {
                    earliest = Some(match earliest {
                        Some(cur) => cur.min(t),
                        None => t,
                    });
                }
            }
            Ok(earliest)
        }
    }
}

fn validate_jitter(jitter_ratio: Option<f32>) -> Result<(), SpawnError> {
    if let Some(j) = jitter_ratio {
        if !j.is_finite() || !(0.0..=1.0).contains(&j) {
            return Err(SpawnError::InvalidConfig(
                "jitter_ratio must be finite and within 0.0..=1.0".into(),
            ));
        }
    }
    Ok(())
}

pub fn is_valid_webhook_route_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() >= 2
        && path.len() <= 256
        && path.chars().all(|c| {
            !matches!(c, '{' | '}' | ':' | '*' | '?' | '#') && !c.is_whitespace() && !c.is_control()
        })
}

pub fn is_valid_secret_ref_name(secret_ref: &str) -> bool {
    !secret_ref.is_empty()
        && secret_ref.len() <= 128
        && secret_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
}

/// Validate a workspace-relative path (`..`, leading `/`, NUL rejected; if `agent_workspace` is
/// supplied and target/ancestors exist on disk, verifies zero symlink escape outside `<agent_ws>`).
pub fn validate_workspace_rel_path(
    rel: &str,
    agent_workspace: Option<&Path>,
    field_name: &str,
) -> Result<(), SpawnError> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(SpawnError::InvalidConfig(format!(
            "{field_name} must be non-empty and contain no NUL byte"
        )));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(SpawnError::InvalidConfig(format!(
            "{field_name} {rel:?} must be workspace-relative, not absolute"
        )));
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SpawnError::InvalidConfig(format!(
                    "{field_name} {rel:?} contains forbidden path traversal component"
                )));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }

    if let Some(ws) = agent_workspace {
        if let Ok(canon_ws) = std::fs::canonicalize(ws) {
            let mut cur = canon_ws.clone();
            for comp in p.components() {
                if let Component::Normal(seg) = comp {
                    cur.push(seg);
                    if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                        if meta.file_type().is_symlink() {
                            return Err(SpawnError::InvalidConfig(format!(
                                "{field_name} {rel:?} traverses a symlink inside workspace"
                            )));
                        }
                        if let Ok(canon_cur) = std::fs::canonicalize(&cur) {
                            if !canon_cur.starts_with(&canon_ws) {
                                return Err(SpawnError::InvalidConfig(format!(
                                    "{field_name} {rel:?} escapes agent workspace"
                                )));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use advance_shared_types::capability::{CapParams, CapabilityId};
    use advance_shared_types::execution::{
        BehaviorSessionMode, EventTrigger, ExecutionId, MisfirePolicy, RestartPolicy,
        TriggerCardinality,
    };
    use serde_json::json;

    fn cap(id: &str) -> Capability {
        Capability {
            id: CapabilityId::new(id),
            params: CapParams::empty(),
        }
    }

    fn base_behavior_spec() -> ExecutionSpec {
        ExecutionSpec {
            id: ExecutionId::new("daily-check"),
            owner_agent_id: "root".into(),
            display_name: Some("Daily Check".into()),
            enabled: true,
            trigger: Trigger::Time(TimeTrigger::Cron {
                expr: "0 9 * * *".into(),
                timezone: "UTC".into(),
                misfire: MisfirePolicy::CatchUpOnce,
                jitter_ratio: None,
            }),
            target: Target::Behavior {
                prompt: "Check inbox.".into(),
                session_mode: BehaviorSessionMode::Main,
            },
            lifecycle: Lifecycle::OneShot {
                timeout_ms: Some(30_000),
                retry: None,
            },
            environment: Environment::Native,
            capabilities: Vec::new(),
            requested_grants: Vec::new(),
            sensitive_params: Vec::new(),
            limits: None,
            owner_device_id: None,
        }
    }

    #[test]
    fn rejects_persistent_plus_behavior() {
        let engine = ExecutionAdmissionEngine::new();
        let mut spec = base_behavior_spec();
        spec.trigger = Trigger::Startup;
        spec.lifecycle = Lifecycle::Persistent {
            restart_policy: RestartPolicy::OnFailure,
            backoff: None,
            shutdown_grace_ms: 5_000,
        };
        let err = engine
            .validate(&spec, None, None, 0, 1_700_000_000_000)
            .unwrap_err();
        assert!(matches!(err, SpawnError::InvalidConfig(_)), "{err:?}");
    }

    #[test]
    fn rejects_periodic_or_continuous_trigger_plus_persistent() {
        let catalog = Arc::new(StaticNativeCatalog::new().with_services(["svc_a"]));
        let engine = ExecutionAdmissionEngine::new().with_native_catalog(catalog);

        let mut spec = ExecutionSpec {
            id: ExecutionId::new("bad-service"),
            owner_agent_id: "root".into(),
            display_name: None,
            enabled: true,
            trigger: Trigger::Time(TimeTrigger::Interval {
                every_ms: 5_000,
                misfire: MisfirePolicy::CatchUpOnce,
                jitter_ratio: None,
            }),
            target: Target::Program {
                entrypoint: ProgramEntrypoint::NativeService {
                    service_id: "svc_a".into(),
                    config: json!({}),
                },
                output_dir: None,
            },
            lifecycle: Lifecycle::Persistent {
                restart_policy: RestartPolicy::Always,
                backoff: None,
                shutdown_grace_ms: 5_000,
            },
            environment: Environment::Native,
            capabilities: Vec::new(),
            requested_grants: Vec::new(),
            sensitive_params: Vec::new(),
            limits: None,
            owner_device_id: None,
        };
        assert!(engine
            .validate(&spec, None, None, 0, 1_700_000_000_000)
            .is_err());

        spec.trigger = Trigger::Event(EventTrigger {
            cardinality: TriggerCardinality::Continuous,
            source: EventSource::FileWatch {
                paths: vec![".".into()],
                glob: None,
                debounce_ms: 500,
            },
        });
        assert!(engine
            .validate(&spec, None, None, 0, 1_700_000_000_000)
            .is_err());

        // Single-start Startup trigger succeeds!
        spec.trigger = Trigger::Startup;
        assert!(engine
            .validate(&spec, None, None, 0, 1_700_000_000_000)
            .is_ok());
    }

    #[test]
    fn enforces_native_allowlist_and_forbid_process_policy_and_device_fence() {
        let engine = ExecutionAdmissionEngine::new()
            .with_process_policy(ProcessPolicy::Forbid)
            .with_local_device_id("dev-mac-1");

        // Unregistered NativeService rejected.
        let mut native_prog = base_behavior_spec();
        native_prog.trigger = Trigger::Manual;
        native_prog.target = Target::Program {
            entrypoint: ProgramEntrypoint::NativeService {
                service_id: "unregistered".into(),
                config: json!({}),
            },
            output_dir: None,
        };
        assert!(matches!(
            engine.validate(&native_prog, None, None, 0, 1_700_000_000_000),
            Err(SpawnError::CapabilityDenied(_))
        ));

        // OsSandbox rejected when ProcessPolicy::Forbid.
        let mut os_prog = base_behavior_spec();
        os_prog.trigger = Trigger::Manual;
        os_prog.environment = Environment::OsSandbox;
        os_prog.target = Target::Program {
            entrypoint: ProgramEntrypoint::OsProcess {
                command: "/usr/bin/true".into(),
                args: Vec::new(),
                cwd_rel: None,
                env_secret_refs: Vec::new(),
            },
            output_dir: None,
        };
        let err = engine
            .validate(&os_prog, None, None, 0, 1_700_000_000_000)
            .unwrap_err();
        assert!(
            matches!(err, SpawnError::CapabilityDenied(ref m) if m.contains("process_forbidden")),
            "{err:?}"
        );

        // Device fence mismatch rejected.
        let ok_spec = base_behavior_spec();
        assert!(engine
            .validate(&ok_spec, None, Some("dev-mac-2"), 0, 1_700_000_000_000)
            .is_err());
        assert!(engine
            .validate(&ok_spec, None, Some("dev-mac-1"), 0, 1_700_000_000_000)
            .is_ok());
    }

    struct DenyHttpGate;
    impl SubmitSubsetGate for DenyHttpGate {
        fn check(&self, _submitter: &str, requested: &[Capability]) -> Result<(), SpawnError> {
            if requested.iter().any(|c| c.id.as_str() == "http") {
                return Err(SpawnError::SubsetViolation("http not granted".into()));
            }
            Ok(())
        }
    }

    #[test]
    fn enforces_submit_subset_gate_on_capabilities_and_grants() {
        let engine = ExecutionAdmissionEngine::new().with_subset_gate(Arc::new(DenyHttpGate));
        let mut spec = base_behavior_spec();
        spec.capabilities = vec![cap("fs")];
        assert!(engine
            .validate(&spec, None, None, 0, 1_700_000_000_000)
            .is_ok());

        spec.requested_grants = vec![cap("http")];
        assert!(matches!(
            engine.validate(&spec, None, None, 0, 1_700_000_000_000),
            Err(SpawnError::SubsetViolation(_))
        ));
    }
}
