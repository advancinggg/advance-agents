//! Opt-in direct-JSON host-fn catalog specs (`fs` / `memory` / `genui`).
//!
//! Each spec invokes the capability crate's direct Rust async API — with ZERO
//! `wasmtime::component::Val` allocation or round-trip (`HostFnBridge` retired
//! in `CONTRACT-261` Phase 3). The original capability/function identity is
//! preserved for L1 `GrantCheck`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use advance_runtime::callable_registry::{
    CallableError, CallableHandler, CallableOutcome, CallableRegistry, CallableSpec,
};
use advance_runtime::host_registry::HostCallContext;
use serde_json::{json, Value};

const FS_NS: &str = "advance:runtime/agent-fs@0.1.0";
const MEMORY_NS: &str = "advance:runtime/agent-memory@0.1.0";
const GENUI_NS: &str = "advance:runtime/agent-genui@0.1.0";

/// Register model-facing `fs` callables (`write`, `read`, `list`, `delete`, `scan`, `mkdir`)
/// directly over [`cap_fs::DirectFsHandlers`] without any `wasmtime::component::Val` bridge.
pub fn register_fs_callables(
    callables: &dyn CallableRegistry,
    fs: &cap_fs::DirectFsHandlers,
    read: super::fs_read::FsReadPaging,
) {
    register_fs_callables_with_pack_skills(callables, fs, read, None);
}

/// [`register_fs_callables`] whose `read` also serves an installed pack's `SKILL.md` for
/// `.agent/skills/<name>/SKILL.md` when the agent's own skills hold no such file (the
/// `# Available Skills` section lists pack skills under that path).
pub fn register_fs_callables_with_pack_skills(
    callables: &dyn CallableRegistry,
    fs: &cap_fs::DirectFsHandlers,
    read: super::fs_read::FsReadPaging,
    pack_skill_docs: Option<super::fs_read::PackSkillDocs>,
) {
    callables.register(CallableSpec {
        capability: "fs".into(),
        name: "write".into(),
        description: "Write a file at the given path with the given text content. Parent directories must already exist (call mkdir first).".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "content": { "type": "string" }
            },
            "required": ["path", "content"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{FS_NS}::write"),
        handler: Arc::new(DirectFsWrite {
            handler: Arc::clone(&fs.write),
        }),
    });

    callables.register(CallableSpec {
        capability: "fs".into(),
        name: "read".into(),
        description: super::fs_read::READ_DESCRIPTION.into(),
        parameters: super::fs_read::read_parameters(),
        idempotent: true,
        original_function: format!("{FS_NS}::read"),
        handler: Arc::new(
            super::fs_read::PagedRead::new(read).with_pack_skill_docs(pack_skill_docs),
        ),
    });

    let path_schema = json!({
        "type": "object",
        "properties": { "path": { "type": "string" } },
        "required": ["path"],
        "additionalProperties": false
    });

    callables.register(CallableSpec {
        capability: "fs".into(),
        name: "list".into(),
        description: "List entries in the directory at the given path.".into(),
        parameters: path_schema.clone(),
        idempotent: true,
        original_function: format!("{FS_NS}::list"),
        handler: Arc::new(DirectFsList {
            handler: Arc::clone(&fs.list),
        }),
    });

    callables.register(CallableSpec {
        capability: "fs".into(),
        name: "delete".into(),
        description: "Delete the file or directory at the given path.".into(),
        parameters: path_schema.clone(),
        idempotent: false,
        original_function: format!("{FS_NS}::delete"),
        handler: Arc::new(DirectFsDelete {
            handler: Arc::clone(&fs.delete),
        }),
    });

    callables.register(CallableSpec {
        capability: "fs".into(),
        name: "scan".into(),
        description: "Scan the directory tree at the given path.".into(),
        parameters: path_schema.clone(),
        idempotent: true,
        original_function: format!("{FS_NS}::scan"),
        handler: Arc::new(DirectFsScan {
            handler: Arc::clone(&fs.scan),
        }),
    });

    callables.register(CallableSpec {
        capability: "fs".into(),
        name: "mkdir".into(),
        description: "Create a directory at the given path, one component at a time. Existing directories are left in place. Parent components that are symlinks are refused.".into(),
        parameters: path_schema,
        idempotent: false,
        original_function: format!("{FS_NS}::mkdir"),
        handler: Arc::new(DirectFsMkdir {
            handler: Arc::clone(&fs.mkdir),
        }),
    });
}

/// Register model-facing `memory` callables (`remember`, `recall`, `forget`, `complete-task`)
/// directly over [`cap_memory::DirectMemoryHandlers`] without any Wasmtime `Val` bridge.
pub fn register_memory_callables(
    callables: &dyn CallableRegistry,
    memory: &cap_memory::DirectMemoryHandlers,
) {
    callables.register(CallableSpec {
        capability: "memory".into(),
        name: "remember".into(),
        description: "Store a memory entry with optional tags.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "content": { "type": "string" },
                "tags": { "type": "array", "items": { "type": "string" } }
            },
            "required": ["content"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{MEMORY_NS}::remember"),
        handler: Arc::new(DirectMemoryRemember {
            handler: Arc::clone(&memory.remember),
        }),
    });

    callables.register(CallableSpec {
        capability: "memory".into(),
        name: "recall".into(),
        description: "Recall memory entries matching a query.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "query": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1 }
            },
            "required": ["query"],
            "additionalProperties": false
        }),
        idempotent: true,
        original_function: format!("{MEMORY_NS}::recall"),
        handler: Arc::new(DirectMemoryRecall {
            handler: Arc::clone(&memory.recall),
        }),
    });

    callables.register(CallableSpec {
        capability: "memory".into(),
        name: "forget".into(),
        description: "Forget a memory entry by id.".into(),
        parameters: json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{MEMORY_NS}::forget"),
        handler: Arc::new(DirectMemoryForget {
            handler: Arc::clone(&memory.forget),
        }),
    });

    callables.register(CallableSpec {
        capability: "memory".into(),
        name: "complete-task".into(),
        description: "Mark the current task as completed once its goal is finished, or pass task_id to mark another of your tasks as completed.".into(),
        parameters: json!({
            "type": "object",
            "properties": { "task_id": { "type": "string" } },
            "additionalProperties": false
        }),
        idempotent: true,
        original_function: format!("{MEMORY_NS}::complete-task"),
        handler: Arc::new(DirectMemoryCompleteTask {
            handler: Arc::clone(&memory.complete_task),
        }),
    });
}

/// Register model-facing `genui` callable (`emit-document`) directly without Wasmtime `Val`.
pub fn register_genui_callables(callables: &dyn CallableRegistry, max_document_bytes: usize) {
    callables.register(CallableSpec {
        capability: "genui".into(),
        name: "emit-document".into(),
        description: "Emit a UI document as JSON.".into(),
        parameters: json!({
            "type": "object",
            "properties": { "document-json": { "type": "string" } },
            "required": ["document-json"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{GENUI_NS}::emit-document"),
        handler: Arc::new(DirectGenUiEmit { max_document_bytes }),
    });
}

fn require_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, CallableError> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| CallableError::InvalidArguments(format!("missing string field `{key}`")))
}

/// What a failed `fs` call says to the model: the canonical JSON `fs-error` variant.
pub(super) fn fs_error_content(err: &cap_fs::error::FsError) -> String {
    cap_fs::error::fs_error_to_json(err).to_string()
}

fn fs_unit_outcome(call_id: String, res: Result<(), cap_fs::FsError>) -> CallableOutcome {
    match res {
        Ok(()) => CallableOutcome {
            call_id,
            content: "ok".into(),
            is_error: false,
        },
        Err(err) => CallableOutcome {
            call_id,
            content: fs_error_content(&err),
            is_error: true,
        },
    }
}

fn memory_err_outcome(call_id: String, err: &cap_memory::WitMemoryError) -> CallableOutcome {
    CallableOutcome {
        call_id,
        content: cap_memory::wit_memory_error_to_json(err).to_string(),
        is_error: true,
    }
}

struct DirectFsWrite {
    handler: Arc<cap_fs::FsWriteHandler>,
}

impl CallableHandler for DirectFsWrite {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let handler = Arc::clone(&self.handler);
        Box::pin(async move {
            let path = require_str(&arguments, "path")?.to_owned();
            let content = require_str(&arguments, "content")?.to_owned();
            let res = handler
                .write_virtual_bytes(&ctx, &path, content.as_bytes())
                .await;
            Ok(fs_unit_outcome(call_id, res))
        })
    }
}

struct DirectFsList {
    handler: Arc<cap_fs::FsListHandler>,
}

impl CallableHandler for DirectFsList {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let handler = Arc::clone(&self.handler);
        Box::pin(async move {
            let path = require_str(&arguments, "path")?.to_owned();
            match handler.list_virtual(&ctx, &path).await {
                Ok(entries) => {
                    let arr = Value::Array(entries.iter().map(cap_fs::entry_to_json).collect());
                    Ok(CallableOutcome {
                        call_id,
                        content: arr.to_string(),
                        is_error: false,
                    })
                }
                Err(err) => Ok(CallableOutcome {
                    call_id,
                    content: fs_error_content(&err),
                    is_error: true,
                }),
            }
        })
    }
}

struct DirectFsDelete {
    handler: Arc<cap_fs::FsDeleteHandler>,
}

impl CallableHandler for DirectFsDelete {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let handler = Arc::clone(&self.handler);
        Box::pin(async move {
            let path = require_str(&arguments, "path")?.to_owned();
            let res = handler.delete_virtual(&ctx, &path).await;
            Ok(fs_unit_outcome(call_id, res))
        })
    }
}

struct DirectFsScan {
    handler: Arc<cap_fs::FsScanHandler>,
}

impl CallableHandler for DirectFsScan {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let handler = Arc::clone(&self.handler);
        Box::pin(async move {
            let path = require_str(&arguments, "path")?.to_owned();
            match handler.scan_virtual(&ctx, &path).await {
                Ok(scan) => Ok(CallableOutcome {
                    call_id,
                    content: cap_fs::scan_result_to_json(&scan).to_string(),
                    is_error: false,
                }),
                Err(err) => Ok(CallableOutcome {
                    call_id,
                    content: fs_error_content(&err),
                    is_error: true,
                }),
            }
        })
    }
}

struct DirectFsMkdir {
    handler: Arc<cap_fs::FsMkdirHandler>,
}

impl CallableHandler for DirectFsMkdir {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let handler = Arc::clone(&self.handler);
        Box::pin(async move {
            let path = require_str(&arguments, "path")?.to_owned();
            let res = handler.mkdir_virtual(&ctx, &path).await;
            Ok(fs_unit_outcome(call_id, res))
        })
    }
}

struct DirectMemoryRemember {
    handler: Arc<cap_memory::wit_impl::RememberHandler>,
}

impl CallableHandler for DirectMemoryRemember {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let handler = Arc::clone(&self.handler);
        Box::pin(async move {
            let content = require_str(&arguments, "content")?.to_owned();
            let tags: Vec<String> = arguments
                .get("tags")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            match handler.remember_direct(&ctx, content, tags).await {
                Ok(id) => Ok(CallableOutcome {
                    call_id,
                    content: id,
                    is_error: false,
                }),
                Err(err) => Ok(memory_err_outcome(call_id, &err)),
            }
        })
    }
}

struct DirectMemoryRecall {
    handler: Arc<cap_memory::wit_impl::RecallHandler>,
}

impl CallableHandler for DirectMemoryRecall {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let handler = Arc::clone(&self.handler);
        Box::pin(async move {
            let query = require_str(&arguments, "query")?.to_owned();
            let limit = arguments
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(10)
                .min(u32::MAX as u64) as u32;
            match handler.recall_direct(&ctx, &query, limit) {
                Ok(entries) => {
                    let arr = Value::Array(
                        entries
                            .iter()
                            .map(cap_memory::memory_entry_to_json)
                            .collect(),
                    );
                    Ok(CallableOutcome {
                        call_id,
                        content: arr.to_string(),
                        is_error: false,
                    })
                }
                Err(err) => Ok(memory_err_outcome(call_id, &err)),
            }
        })
    }
}

struct DirectMemoryForget {
    handler: Arc<cap_memory::wit_impl::ForgetHandler>,
}

impl CallableHandler for DirectMemoryForget {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let handler = Arc::clone(&self.handler);
        Box::pin(async move {
            let id = require_str(&arguments, "id")?.to_owned();
            match handler.forget_direct(&ctx, &id) {
                Ok(()) => Ok(CallableOutcome {
                    call_id,
                    content: "ok".into(),
                    is_error: false,
                }),
                Err(err) => Ok(memory_err_outcome(call_id, &err)),
            }
        })
    }
}

struct DirectMemoryCompleteTask {
    handler: Arc<cap_memory::wit_impl::CompleteTaskHandler>,
}

impl CallableHandler for DirectMemoryCompleteTask {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let handler = Arc::clone(&self.handler);
        Box::pin(async move {
            let requested = match arguments.get("task_id") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => {
                    return Err(CallableError::InvalidArguments(
                        "field `task_id` must be a string".into(),
                    ))
                }
            };
            match handler.complete_task_direct(&ctx, requested.as_deref()) {
                Ok(label) => Ok(CallableOutcome {
                    call_id,
                    content: label,
                    is_error: false,
                }),
                Err(err) => Ok(memory_err_outcome(call_id, &err)),
            }
        })
    }
}

struct DirectGenUiEmit {
    max_document_bytes: usize,
}

impl CallableHandler for DirectGenUiEmit {
    fn call(
        &self,
        _ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let max_document_bytes = self.max_document_bytes;
        Box::pin(async move {
            let document_json = require_str(&arguments, "document-json")?;
            match advance_runtime::agent_genui::emit_document_direct(
                document_json,
                max_document_bytes,
            ) {
                Ok(doc_id) => Ok(CallableOutcome {
                    call_id,
                    content: doc_id,
                    is_error: false,
                }),
                Err(err_json) => Ok(CallableOutcome {
                    call_id,
                    content: err_json.to_string(),
                    is_error: true,
                }),
            }
        })
    }
}

#[cfg(test)]
mod complete_task_tests {
    use super::*;
    use advance_runtime::callable_registry::InMemoryCallableRegistry;
    use advance_runtime::host_registry::InMemoryHostRegistry;

    #[tokio::test]
    async fn memory_callables_include_complete_task_and_encode_optional_task_id() {
        let hosts = InMemoryHostRegistry::new();
        let store = Arc::new(cap_memory::MemoryStore::new());
        let cursors = Arc::new(cap_memory::L6CursorStore::new());
        let direct_mem = cap_memory::register_agent_memory(
            &hosts,
            store,
            Arc::new(cap_memory::NoopEventBus),
            cursors.clone(),
        );
        let callables = InMemoryCallableRegistry::new();
        register_memory_callables(&callables, &direct_mem);
        let spec = callables
            .lookup("complete-task")
            .expect("complete-task callable registered");
        assert_eq!(spec.capability, "memory");
        assert!(spec.idempotent);

        let ctx = HostCallContext {
            agent_id: "root".into(),
            trace_id: "tr-1".into(),
            turn_id: None,
            transcript_scope: None,
            capability: "memory".into(),
            function: spec.original_function.clone(),
            run_id: None,
            iteration: None,
        };
        let out = spec
            .handler
            .call(ctx, "c1".into(), json!({}))
            .await
            .expect("call ok");
        assert!(!out.is_error);
        assert_eq!(out.content, "current-task");
        assert_eq!(cursors.take_pending_completions("root").len(), 1);
    }
}
