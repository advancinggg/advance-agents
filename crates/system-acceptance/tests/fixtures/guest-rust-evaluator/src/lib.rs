//! Evaluator WASM tool fixture (`advance:runtime/tool-exports@0.1.0`) for SYS-AC-201.
//!
//! Exports `tool-exports` (`describe` + `execute`), returning `{"score": <N>}` as
//! UTF-8 JSON bytes so `ExecutingComponentMetricReader` executes it over the unified
//! `ToolEngineHandle` (`cap-tools` `LazyToolRegistry`) and parses `output_key = "score"`.

wit_bindgen::generate!({
    path: "wit",
    world: "evaluator-tool",
});

use exports::advance::runtime::tool_exports::{Guest, MethodInfo, ToolDescription};

#[cfg(not(feature = "low"))]
const SCORE_JSON: &[u8] = br#"{"score":0.95}"#;
#[cfg(feature = "low")]
const SCORE_JSON: &[u8] = br#"{"score":0.40}"#;

struct Evaluator;

impl Guest for Evaluator {
    fn describe() -> ToolDescription {
        ToolDescription {
            description: "SYS-AC-201 guardrail evaluator".into(),
            methods: vec![MethodInfo {
                name: "evaluate".into(),
                description: Some("Compute iteration guardrail score".into()),
                input_schema: None,
                output_schema: None,
                idempotent: Some(true),
            }],
        }
    }

    fn execute(_method: String, _params: Vec<u8>) -> Result<Vec<u8>, String> {
        Ok(SCORE_JSON.to_vec())
    }
}

export!(Evaluator with_types_in crate);
