//! Production evaluator-executing [`ComponentMetricReader`] — the SYS-AC-201
//! witness-floor seam over `cap-tools` `tool-exports` (`OneShot Wasm Program`).
//!
//! [`ExecutingComponentMetricReader`] executes a resolved evaluator WASM tool
//! component once via [`cap_tools::LazyToolRegistry`] over `runtime.tool_engine_handle()`
//! (with fuel + shared trapping epoch preemption + wall-clock timeout) and caches
//! the parsed JSON output so the synchronous [`ComponentMetricReader::read_component_metric`]
//! performs a pure in-memory lookup.

use std::num::NonZeroUsize;
use std::time::Duration;

use advance_runtime::ComponentRuntime;
use advance_scheduler::types::MAX_WIRE_BYTES_LEN;
use advance_scheduler_auto_loop::{ComponentMetricReader, EvaluatorSpec, MetricReadError};
use cap_tools::{LazyRegistryConfig, LazyToolRegistry, ToolRegistry};

/// Wall-clock budget for a single evaluator execution.
const EVALUATOR_RUN_TIMEOUT: Duration = Duration::from_secs(30);

/// A [`ComponentMetricReader`] backed by a single real execution of a resolved
/// evaluator WASM component (`advance:runtime/tool-exports@0.1.0`).
pub struct ExecutingComponentMetricReader {
    output: serde_json::Value,
}

impl ExecutingComponentMetricReader {
    /// Execute `spec`'s evaluator WASM component ONCE over `runtime.tool_engine_handle()`
    /// and capture its output JSON.
    pub async fn run(
        runtime: &ComponentRuntime,
        spec: &EvaluatorSpec,
        component_id: &str,
        _trace_id: &str,
    ) -> Result<Self, MetricReadError> {
        if !spec.capabilities.is_empty() {
            return Err(MetricReadError::Parse(format!(
                "evaluator declares {} capability/-ies, but the no-caps execution path supports \
                 only capability-free evaluators",
                spec.capabilities.len()
            )));
        }

        let component_bytes = normalize_to_component(&spec.binary)?;
        let config = LazyRegistryConfig {
            max_tool_instances: NonZeroUsize::new(2).expect("non-zero"),
            lazy_load_timeout: EVALUATOR_RUN_TIMEOUT,
            max_result_bytes: MAX_WIRE_BYTES_LEN,
            tool_invoke_timeout: EVALUATOR_RUN_TIMEOUT,
            tool_fuel_per_call: Some(advance_runtime::config::DEFAULT_TOOL_FUEL_PER_CALL),
            bring_up_describe_timeout: EVALUATOR_RUN_TIMEOUT,
            ..LazyRegistryConfig::default()
        };
        let registry = LazyToolRegistry::new_with_engine(config, runtime.tool_engine_handle());
        let tool_id = if component_id.is_empty() {
            "auto-evaluator"
        } else {
            component_id
        };
        registry
            .register_binary(tool_id.to_owned(), component_bytes)
            .await;
        registry.load(tool_id).await.map_err(|e| {
            MetricReadError::Parse(format!(
                "evaluator component failed to load: {}",
                truncate_guest_text(&e.to_string())
            ))
        })?;
        let method = registry
            .list()
            .await
            .into_iter()
            .find(|t| t.id == tool_id)
            .and_then(|t| t.methods.into_iter().next().map(|m| m.name))
            .unwrap_or_else(|| "evaluate".to_owned());
        let bytes = registry
            .invoke(tool_id, &method, b"{}")
            .await
            .map_err(|e| {
                MetricReadError::Parse(format!(
                    "evaluator execution failed: {}",
                    truncate_guest_text(&e.to_string())
                ))
            })?;
        if bytes.len() > MAX_WIRE_BYTES_LEN {
            return Err(MetricReadError::Parse(format!(
                "evaluator output {} bytes exceeds MAX_WIRE_BYTES_LEN ({MAX_WIRE_BYTES_LEN})",
                bytes.len()
            )));
        }
        let output: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
            MetricReadError::Parse(format!("evaluator output is not valid JSON: {e}"))
        })?;
        Ok(Self { output })
    }
}

fn normalize_to_component(binary: &[u8]) -> Result<Vec<u8>, MetricReadError> {
    let is_core_module = binary.len() >= 8 && &binary[0..4] == b"\0asm" && binary[4] == 0x01;
    if is_core_module {
        build_agent::encode_core_to_component(binary).map_err(|e| {
            MetricReadError::Parse(format!("evaluator core module failed to encode: {e:?}"))
        })
    } else {
        Ok(binary.to_vec())
    }
}

fn truncate_guest_text(s: &str) -> String {
    const MAX_GUEST_TEXT: usize = 200;
    if s.len() <= MAX_GUEST_TEXT {
        return s.to_string();
    }
    let mut end = MAX_GUEST_TEXT;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… ({} bytes total, truncated)", &s[..end], s.len())
}

fn json_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

impl ComponentMetricReader for ExecutingComponentMetricReader {
    fn read_component_metric(&self, output_key: &str) -> Result<f64, MetricReadError> {
        let value = self
            .output
            .get(output_key)
            .ok_or_else(|| MetricReadError::NotFound(output_key.to_string()))?;
        let metric = value.as_f64().ok_or_else(|| {
            MetricReadError::Parse(format!(
                "metric `{output_key}` is not a JSON number (got a {})",
                json_kind(value)
            ))
        })?;
        if !metric.is_finite() {
            return Err(MetricReadError::Parse(format!(
                "metric `{output_key}` is non-finite: {metric}"
            )));
        }
        Ok(metric)
    }
}
