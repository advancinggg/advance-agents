//! `Scheduler` tick/extension coordinator and readiness gate.

use std::sync::Arc;

use thiserror::Error;

use crate::agent_loop::AgentLoopDriverImpl;
use crate::contracts::SchedulerExtension;
use crate::hook::RuntimeReadiness;
use crate::trigger_bus::TriggerBusDispatchImpl;
use crate::types::{ComponentEvent, SchedulerTick};

/// Scheduler coordinator struct holding the shared `TriggerBusDispatchImpl`,
/// optional `AgentLoopDriverImpl`, and registered `SchedulerExtension`s.
pub struct Scheduler {
    pub trigger_bus: Arc<TriggerBusDispatchImpl>,
    pub agent_loop: Option<Arc<AgentLoopDriverImpl>>,
    extensions: Vec<Arc<dyn SchedulerExtension>>,
}

impl Scheduler {
    pub fn new(trigger_bus: Arc<TriggerBusDispatchImpl>) -> Self {
        Self {
            trigger_bus,
            agent_loop: None,
            extensions: Vec::new(),
        }
    }

    pub fn register_extension(&mut self, ext: Arc<dyn SchedulerExtension>) {
        self.extensions.push(ext);
    }

    pub fn extension_names(&self) -> Vec<&str> {
        self.extensions.iter().map(|e| e.name()).collect()
    }

    pub async fn dispatch_tick(&self, tick: SchedulerTick) {
        for ext in &self.extensions {
            ext.on_tick(tick).await;
        }
    }

    pub async fn dispatch_component_event(&self, event: ComponentEvent) {
        for ext in &self.extensions {
            ext.on_component_event(event.clone()).await;
        }
    }

    pub fn with_agent_loop(mut self, agent_loop: Arc<AgentLoopDriverImpl>) -> Self {
        self.agent_loop = Some(agent_loop);
        self
    }

    pub async fn start_with_readiness(
        &self,
        probe: Arc<dyn RuntimeReadiness>,
    ) -> Result<(), SchedulerStartError> {
        if !probe.is_ready().await {
            return Err(SchedulerStartError::RuntimeNotReady);
        }
        Ok(())
    }
}

/// Scheduler-crate-local error enum for `start_with_readiness`.
#[derive(Debug, Error)]
pub enum SchedulerStartError {
    #[error("MODULE-001 runtime reports not ready (HostRegistry probe returned false)")]
    RuntimeNotReady,
}
