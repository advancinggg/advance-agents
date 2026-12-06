//! Tier 1b ⑥ — child-agent roster.
//!
//! Renders **direct** `AgentKind::Child` nodes of the assembling agent as
//! `# Available Children`. Grandchildren are excluded (parent match is
//! one hop). `AgentKind::Sub` stays in the Tier 2 ⑬ delegates section so
//! the two inventories do not double-render.
//!
//! **Omit-when-empty**: unlike `# Available Delegates` (always-header), this
//! section is omitted entirely when there are no matching children, so
//! empty-tree assemble output stays byte-identical to the pre-roster
//! prompts.
//!
//! Each Child carries status (including Terminated / Failed, so a parent
//! can see a child that hung), its workspace as a path relative to the
//! parent's (the parent's fs tools take paths relative to its own
//! workspace), optional `template_ref`, capability ids, and the child's
//! `AGENTS.md` when the identity port can read it.

use std::collections::HashMap;

use advance_shared_types::agent_tree::{AgentId, AgentKind, AgentStatus};
use advance_shared_types::token_estimate::{estimate_text_tokens, truncate_text_to_tokens};
use advance_shared_types::traits::AgentTreeSnapshot;

use crate::ports::AgentIdentityReader;
use crate::tier2::{sanitize_description, sanitize_identity_document};
use crate::tier2_delegates::join_caps_capped;
use crate::warning_queue::is_valid_agent_id;

/// Maximum tokens rendered from a child's `AGENTS.md` role summary in Tier 1b ⑥
/// (PRD §11.3.2: ~50–100 tokens per child).
pub const CHILD_AGENTS_MD_MAX_TOKENS: usize = 100;

fn status_label(status: &AgentStatus) -> &'static str {
    match status {
        AgentStatus::Active => "active",
        AgentStatus::Paused => "paused",
        AgentStatus::Terminated => "terminated",
        AgentStatus::Failed => "failed",
    }
}

/// Build the Tier 1b ⑥ child roster. `None` when `agent_id` is invalid or
/// the tree has no matching direct Child.
pub async fn format_available_children_section(
    snap: &dyn AgentTreeSnapshot,
    identity: &dyn AgentIdentityReader,
    agent_id: &str,
) -> Option<String> {
    format_available_children_section_with_aliases(snap, identity, agent_id, &[]).await
}

/// Alias-aware variant — matches `node.parent` against `{agent_id} ∪ aliases`
/// so a Child recorded under the BARE cap-id surfaces on a COLON-keyed
/// assemble turn (same colon/bare bridge as `# Available Delegates`).
pub async fn format_available_children_section_with_aliases(
    snap: &dyn AgentTreeSnapshot,
    identity: &dyn AgentIdentityReader,
    agent_id: &str,
    aliases: &[String],
) -> Option<String> {
    format_available_children_section_with_stats(snap, identity, agent_id, aliases, &HashMap::new())
        .await
}

/// Alias-aware child roster that also renders each child's active task count when
/// `active_tasks` carries an entry for the child's id (PRD §11.3.2 ⑥ `child-stats()`).
pub async fn format_available_children_section_with_stats(
    snap: &dyn AgentTreeSnapshot,
    identity: &dyn AgentIdentityReader,
    agent_id: &str,
    aliases: &[String],
    active_tasks: &HashMap<String, u32>,
) -> Option<String> {
    let mut keys: Vec<AgentId> = Vec::with_capacity(1 + aliases.len());
    if is_valid_agent_id(agent_id) {
        keys.push(AgentId(agent_id.to_string()));
    }
    for a in aliases {
        if a != agent_id && is_valid_agent_id(a) && !keys.iter().any(|k| k.0 == *a) {
            keys.push(AgentId(a.clone()));
        }
    }
    if keys.is_empty() {
        return None;
    }

    let data = snap.snapshot();
    let mut blocks = String::new();
    for node in &data.nodes {
        if node.kind != AgentKind::Child {
            continue;
        }
        match node.parent.as_ref() {
            Some(p) if keys.contains(p) => {}
            _ => continue,
        }
        let name = sanitize_description(&data.handle_of(&node.id));
        // The child's workspace as the parent's fs tools name it: relative to the parent's
        // own workspace, where a child is spawned. One outside it, or a parent the tree does
        // not show, gets no line, so the prompt shows no host path.
        let workspace = data
            .nodes
            .iter()
            .find(|n| Some(&n.id) == node.parent.as_ref())
            .and_then(|parent| {
                node.workspace_path
                    .strip_prefix(&parent.workspace_path)
                    .ok()
            })
            .filter(|relative| !relative.as_os_str().is_empty())
            .map(|relative| sanitize_description(&relative.display().to_string()));
        let caps = sanitize_description(&join_caps_capped(&node.capabilities));
        if !blocks.is_empty() {
            blocks.push('\n');
        }
        blocks.push_str(&format!("## {name}\n"));
        blocks.push_str(&format!("- status: {}\n", status_label(&node.status)));
        if let Some(count) = active_tasks.get(&node.id.0) {
            blocks.push_str(&format!("- active tasks: {count}\n"));
        }
        if let Some(workspace) = &workspace {
            blocks.push_str(&format!("- workspace: {workspace}\n"));
        }
        if let Some(template) = node.template_ref.as_deref() {
            let safe = sanitize_description(template);
            if !safe.trim().is_empty() {
                blocks.push_str(&format!("- template: {safe}\n"));
            }
        }
        blocks.push_str(&format!("- capabilities: {caps}\n"));
        if let Some(document) = identity.agents_md_for_workspace(&node.workspace_path).await {
            let safe = summarize_child_identity(&sanitize_identity_document(&document));
            if !safe.trim().is_empty() {
                blocks.push('\n');
                blocks.push_str(&safe);
                if !safe.ends_with('\n') {
                    blocks.push('\n');
                }
            }
        }
    }
    if blocks.is_empty() {
        return None;
    }
    let mut section = String::from("# Available Children\n\n");
    section.push_str(&blocks);
    Some(section)
}

/// Keep a short `AGENTS.md` whole; when longer than [`CHILD_AGENTS_MD_MAX_TOKENS`],
/// extract the opening heading + first paragraph (capped at [`CHILD_AGENTS_MD_MAX_TOKENS`])
/// per PRD §11.3.2 ⑥ (~50–100 tokens role summary).
fn summarize_child_identity(safe: &str) -> String {
    let trimmed = safe.trim();
    if estimate_text_tokens(trimmed) <= CHILD_AGENTS_MD_MAX_TOKENS {
        return trimmed.to_string();
    }
    let mut paragraphs = trimmed
        .split("\n\n")
        .map(str::trim)
        .filter(|p| !p.is_empty());
    let first = paragraphs.next().unwrap_or("");
    let opening = if first.starts_with('#') {
        match paragraphs.next() {
            Some(second) => format!("{first}\n\n{second}"),
            None => first.to_string(),
        }
    } else {
        first.to_string()
    };
    let capped = truncate_text_to_tokens(&opening, CHILD_AGENTS_MD_MAX_TOKENS).trim_end();
    if capped.len() < trimmed.len() {
        format!("{capped}…")
    } else {
        capped.to_string()
    }
}
