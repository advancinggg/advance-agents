//! Regression tests for P0 `ToolEngine` CPU fuel + shared `EpochTickerHandle` preemption
//! and mid-turn cancellation (`CONTRACT-259`).
//!
//! Proves that an infinite-loop `(loop (br 0))` WASM tool guest traps cleanly on:
//! 1. Per-call CPU fuel exhaustion (`wasm.fuel_enabled = true`, `tool_fuel_per_call = Some(_)`),
//! 2. Shared OS-thread epoch ticker deadline (`wasm.fuel_enabled = false`, `tool_fuel_per_call = None`),
//!    even when `ComponentRuntime::instantiate_advance_host_async` is NEVER called!
//! 3. Mid-turn operator cancellation (`TurnCancelPort`) in `< 250ms` without hanging a
//!    `current_thread` Tokio async executor.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use advance_runtime::component_loader::ComponentRuntime;
use advance_runtime::config::WasmConfig;
use advance_shared_types::turn_cancel::TurnCancelPort;
use cap_tools::{LazyRegistryConfig, LazyToolRegistry, ToolError, ToolRegistry};
use tokio::sync::watch;

/// Build a valid Component implementing `advance:runtime/tool-exports@0.1.0`:
/// - `describe()` returns `{ description: "spin", methods: [{ name: "spin", ... }] }`
/// - `execute(method, params)` enters a tight CPU infinite loop `(loop (br 0))`.
fn build_infinite_loop_tool_component() -> Vec<u8> {
    use wit_component::{embed_component_metadata, ComponentEncoder, StringEncoding};
    use wit_parser::Resolve;

    const WIT: &str = r#"
        package advance:runtime@0.1.0;

        interface tool-exports {
            record method-info {
                name: string,
                description: option<string>,
                input-schema: option<string>,
                output-schema: option<string>,
                idempotent: option<bool>,
            }
            record tool-description {
                description: string,
                methods: list<method-info>,
            }
            describe: func() -> tool-description;
            execute: func(method: string, params: list<u8>) -> result<list<u8>, string>;
        }

        world tool-world {
            export tool-exports;
        }
    "#;

    // Canonical ABI layout for `describe() -> tool-description`:
    // Retptr at static offset 64:
    //   [64..68]: description ptr (16)
    //   [68..72]: description len (4 = "spin")
    //   [72..76]: methods list ptr (128)
    //   [76..80]: methods list len (1)
    // Method record at offset 128 (size = 8 + 12 + 12 + 12 + 2 -> 48 bytes):
    //   [128..132]: name ptr (16)
    //   [132..136]: name len (4 = "spin")
    //   [136..180]: zeroed -> None for description, input-schema, output-schema, idempotent!
    const CORE_WAT: &str = r#"
        (module
            (memory (export "memory") 1)
            (data (i32.const 16) "spin")
            (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
                (i32.const 256)
            )
            (func (export "advance:runtime/tool-exports@0.1.0#describe") (result i32)
                (i32.store (i32.const 64) (i32.const 16))
                (i32.store (i32.const 68) (i32.const 4))
                (i32.store (i32.const 72) (i32.const 128))
                (i32.store (i32.const 76) (i32.const 1))
                (i32.store (i32.const 128) (i32.const 16))
                (i32.store (i32.const 132) (i32.const 4))
                (i32.const 64)
            )
            (func (export "advance:runtime/tool-exports@0.1.0#execute")
                (param i32 i32 i32 i32) (result i32)
                (loop (br 0))
                (i32.const 256)
            )
        )
    "#;

    let mut core = wat::parse_str(CORE_WAT).expect("WAT compiles");
    let mut resolve = Resolve::default();
    let pkg = resolve.push_str("inline.wit", WIT).expect("WIT parses");
    let world = resolve
        .select_world(&[pkg], Some("tool-world"))
        .expect("world found");
    embed_component_metadata(&mut core, &resolve, world, StringEncoding::UTF8)
        .expect("embed component metadata");
    ComponentEncoder::default()
        .validate(true)
        .module(&core)
        .expect("core module accepted")
        .encode()
        .expect("component encoded")
}

#[tokio::test(flavor = "current_thread")]
async fn infinite_loop_wasm_tool_traps_on_fuel_without_hanging_executor() {
    let wasm_cfg = WasmConfig::default();
    assert!(
        wasm_cfg.fuel_enabled,
        "wasm.fuel_enabled must default to true"
    );
    let rt = ComponentRuntime::new(&wasm_cfg).expect("ComponentRuntime");
    let reg_cfg = LazyRegistryConfig {
        max_tool_instances: NonZeroUsize::new(2).unwrap(),
        tool_invoke_timeout: Duration::from_secs(5),
        tool_fuel_per_call: Some(250_000),
        ..Default::default()
    };
    let reg = LazyToolRegistry::new_with_engine(reg_cfg, rt.tool_engine_handle());
    reg.register_binary("skill::spin", build_infinite_loop_tool_component())
        .await;

    let started = Instant::now();
    let err = reg
        .invoke("skill::spin", "spin", b"{}")
        .await
        .expect_err("infinite loop must trap on fuel exhaustion");
    assert!(
        matches!(err, ToolError::InvocationFailed(_)),
        "expected InvocationFailed trap, got {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "fuel exhaustion should trap promptly without waiting for 5s wall timeout; took {:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn infinite_loop_wasm_tool_traps_on_shared_epoch_ticker_without_host_instantiate() {
    // Disable fuel completely so ONLY the shared OS-thread EpochTickerHandle inside
    // ToolEngineHandle can preempt the `(loop (br 0))` guest on a `current_thread` runtime!
    // Notably, `ComponentRuntime::instantiate_advance_host_async` is NEVER called here.
    let wasm_cfg = WasmConfig {
        max_memory_pages: 256,
        epoch_interruption_ms: 25,
        fuel_enabled: false,
    };
    let rt = ComponentRuntime::new(&wasm_cfg).expect("ComponentRuntime");
    let reg_cfg = LazyRegistryConfig {
        max_tool_instances: NonZeroUsize::new(2).unwrap(),
        tool_invoke_timeout: Duration::from_millis(120),
        tool_fuel_per_call: None,
        ..Default::default()
    };
    let reg = LazyToolRegistry::new_with_engine(reg_cfg, rt.tool_engine_handle());
    reg.register_binary("skill::spin-epoch", build_infinite_loop_tool_component())
        .await;

    let started = Instant::now();
    let err = reg
        .invoke("skill::spin-epoch", "spin", b"{}")
        .await
        .expect_err("infinite loop must trap via shared EpochTickerHandle");
    assert!(
        matches!(err, ToolError::InvocationFailed(_)),
        "expected InvocationFailed on epoch timeout, got {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "shared epoch ticker must preempt current_thread spin promptly; took {:?}",
        started.elapsed()
    );
}

struct TestTurnCancelPort {
    cancelled: AtomicBool,
    tx: watch::Sender<bool>,
}

impl TestTurnCancelPort {
    fn new() -> Self {
        let (tx, _) = watch::channel(false);
        Self {
            cancelled: AtomicBool::new(false),
            tx,
        }
    }
}

impl TurnCancelPort for TestTurnCancelPort {
    fn cancel_active_turn(
        &self,
        _agent_id: &str,
        _expected_turn_id: Option<&str>,
        _reason: &str,
    ) -> Option<String> {
        self.cancelled.store(true, Ordering::SeqCst);
        let _ = self.tx.send_replace(true);
        Some("turn-1".into())
    }

    fn active_turn_id(&self, _agent_id: &str) -> Option<String> {
        Some("turn-1".into())
    }

    fn is_turn_cancelled(&self, _agent_id: &str, _expected_turn_id: Option<&str>) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn subscribe_turn_cancel(
        &self,
        _agent_id: &str,
        _expected_turn_id: Option<&str>,
    ) -> Option<watch::Receiver<bool>> {
        Some(self.tx.subscribe())
    }

    fn set_agent_paused(&self, _agent_id: &str, _paused: bool) {}

    fn is_agent_paused(&self, _agent_id: &str) -> bool {
        false
    }
}

#[tokio::test(flavor = "current_thread")]
async fn infinite_loop_wasm_tool_aborts_under_250ms_on_mid_turn_cancel() {
    let wasm_cfg = WasmConfig {
        max_memory_pages: 256,
        epoch_interruption_ms: 25,
        fuel_enabled: false,
    };
    let rt = ComponentRuntime::new(&wasm_cfg).expect("ComponentRuntime");
    let cancel_port = Arc::new(TestTurnCancelPort::new());
    let reg_cfg = LazyRegistryConfig {
        max_tool_instances: NonZeroUsize::new(2).unwrap(),
        tool_invoke_timeout: Duration::from_secs(10),
        tool_fuel_per_call: None,
        ..Default::default()
    };
    let reg = Arc::new(
        LazyToolRegistry::new_with_engine(reg_cfg, rt.tool_engine_handle())
            .with_turn_cancel_port(cancel_port.clone()),
    );
    reg.register_binary("skill::spin-cancel", build_infinite_loop_tool_component())
        .await;

    let cancel_clone = Arc::clone(&cancel_port);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel_clone.cancel_active_turn("root", None, "operator stop");
    });

    let started = Instant::now();
    let err = reg
        .invoke_as("root", "skill::spin-cancel", "spin", b"{}")
        .await
        .expect_err("mid-turn cancel must abort spinning WASM tool");
    let elapsed = started.elapsed();
    assert!(
        matches!(err, ToolError::InvocationFailed(_)),
        "expected InvocationFailed on cancel, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_millis(250),
        "mid-turn cancel must abort WASM loop in < 250ms; took {elapsed:?}"
    );
}
