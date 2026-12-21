//! Layer 3 callable catalog + dispatch (ADR 2026-10-24).

pub mod catalog;
pub mod dispatch;
pub mod executions;
pub mod fs_read;
pub mod host_fn;
pub mod layer3;
pub mod multi_agent;
pub mod specs;

pub use catalog::{project_catalog, CatalogHostFnInventory, ProjectedCatalog};
pub use dispatch::{
    mcp_invoke_grant_parts, AgentCapsLookup, CallableDispatcher, StaticCaps, TreeCapsLookup,
    INVOKE_MCP_TOOL_FUNCTION, TOOL_INVOKE_FUNCTION,
};
pub use executions::{register_execution_callables, ExecutionCallableDeps};
pub use fs_read::{read_page_tokens, FsReadPaging, PackSkillDocs, ReadPageTokens};
pub use host_fn::register_agent_callables;
pub use layer3::HomeLayer3Caps;
pub use multi_agent::{
    register_lifecycle_callables, register_messaging_callables, LifecycleCallableDeps,
    MessagingCallableDeps,
};
pub use specs::{
    register_fs_callables, register_fs_callables_with_pack_skills, register_genui_callables,
    register_memory_callables,
};
