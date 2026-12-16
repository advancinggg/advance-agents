//! MODULE-014 contract traits.
//!
//! Object-safety + `Send + Sync` are regression-locked in `tests/object_safety.rs`.

use async_trait::async_trait;

use crate::types::{
    ComponentConfig, ComponentEvent, SchedulerTick, SubscriptionId, TrapError, TriggerSubscription,
    WasmInstance,
};
use advance_shared_types::event::Event;

/// CONTRACT-131 — subscription + fan-out dispatcher for the Trigger Bus.
pub trait TriggerBusDispatch: Send + Sync {
    fn subscribe(&self, subscription: TriggerSubscription) -> SubscriptionId;
    fn unsubscribe(&self, id: SubscriptionId);
    fn dispatch(&self, event: Event);
}

/// CONTRACT-132 — drives a single agent message loop, invoking
/// inverted `ContextAssembler` / `MailboxReader` /
/// `AgentActionDispatcher` / `PostProcessorHook` traits.
#[async_trait]
pub trait AgentLoopDriver: Send + Sync {
    async fn run_agent(
        &self,
        agent_id: &str,
        component_config: ComponentConfig,
        instance: WasmInstance,
    );
    async fn handle_trap(&self, agent_id: &str, trap: TrapError);
}

/// CONTRACT-133 — extension slot for scheduler-piggyback drivers
/// (notably MODULE-015's AutoLoopDriver and `ExecutionSleepJumpExtension`).
#[async_trait]
pub trait SchedulerExtension: Send + Sync {
    fn name(&self) -> &str;
    async fn on_tick(&self, tick: SchedulerTick);
    async fn on_component_event(&self, event: ComponentEvent);
}
