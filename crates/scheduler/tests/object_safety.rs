//! Object-safety verification for MODULE-014 contract traits + scheduler-local traits.

use advance_scheduler::contracts::{AgentLoopDriver, SchedulerExtension, TriggerBusDispatch};
use advance_scheduler::hook::{
    ExecutionBreakerGate, FileWatchSource, MessageHandler, RunBootstrap, RuntimeReadiness,
    WebhookSource,
};
use advance_scheduler::trigger_source::TriggerSource;

fn assert_send_sync<T: Send + Sync + ?Sized>() {}

#[test]
fn traits_are_object_safe() {
    let _f2: fn(Box<dyn TriggerBusDispatch>) = |_| {};
    let _f3: fn(Box<dyn AgentLoopDriver>) = |_| {};
    let _f4: fn(Box<dyn SchedulerExtension>) = |_| {};
    let _f6: fn(Box<dyn RunBootstrap>) = |_| {};
    let _f7: fn(Box<dyn MessageHandler>) = |_| {};
    let _f8: fn(Box<dyn RuntimeReadiness>) = |_| {};
    let _f9: fn(Box<dyn FileWatchSource>) = |_| {};
    let _f10: fn(Box<dyn WebhookSource>) = |_| {};
    let _f11: fn(Box<dyn TriggerSource>) = |_| {};
    let _f12: fn(Box<dyn ExecutionBreakerGate>) = |_| {};

    assert_send_sync::<Box<dyn TriggerBusDispatch>>();
    assert_send_sync::<Box<dyn AgentLoopDriver>>();
    assert_send_sync::<Box<dyn SchedulerExtension>>();
    assert_send_sync::<Box<dyn RunBootstrap>>();
    assert_send_sync::<Box<dyn MessageHandler>>();
    assert_send_sync::<Box<dyn RuntimeReadiness>>();
    assert_send_sync::<Box<dyn FileWatchSource>>();
    assert_send_sync::<Box<dyn WebhookSource>>();
    assert_send_sync::<Box<dyn TriggerSource>>();
    assert_send_sync::<Box<dyn ExecutionBreakerGate>>();
}
