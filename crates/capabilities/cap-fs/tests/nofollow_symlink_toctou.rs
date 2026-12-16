//! `CONTRACT-261` unit/integration witness for `cap-fs` `O_NOFOLLOW` leaf & intermediate
//! symlink/TOCTOU refusal when concurrent `OsSandbox` processes operate inside `<agent_ws>`.

use std::collections::HashMap;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::Arc;

use advance_shared_types::agent_tree::{
    AgentId, AgentKind, AgentNode, AgentStatus, AgentTreeReader, AgentTreeSnapshot,
    AgentTreeSnapshotData, Capability,
};
use cap_fs::nofollow_io::{
    atomic_write_nofollow, list_dir_nofollow, mkdir_ensure_dir_nofollow, open_file_read_nofollow,
    unlink_file_nofollow,
};
use cap_fs::{DefaultVirtualPathResolver, FsError, VirtualPathResolver};

struct SingleAgentTree(PathBuf);

impl AgentTreeReader for SingleAgentTree {
    fn parent_of(&self, _agent_id: &str) -> Option<String> {
        None
    }
    fn children_of(&self, _agent_id: &str) -> Vec<String> {
        Vec::new()
    }
    fn siblings_of(&self, _agent_id: &str) -> Vec<String> {
        Vec::new()
    }
    fn agent_exists(&self, agent_id: &str) -> bool {
        agent_id == "root"
    }
    fn agent_kind(&self, agent_id: &str) -> Option<AgentKind> {
        (agent_id == "root").then_some(AgentKind::Root)
    }
    fn capabilities(&self, _agent_id: &str) -> Vec<Capability> {
        Vec::new()
    }
}

impl AgentTreeSnapshot for SingleAgentTree {
    fn snapshot(&self) -> AgentTreeSnapshotData {
        let root_id = AgentId("root".into());
        let mut parent_of = HashMap::new();
        parent_of.insert(root_id.clone(), None);
        AgentTreeSnapshotData {
            nodes: vec![self.node()],
            parent_of,
            children_of: HashMap::new(),
            peer_slug_map: HashMap::new(),
            handles: HashMap::new(),
            revision: 1,
        }
    }
}

impl SingleAgentTree {
    fn node(&self) -> AgentNode {
        AgentNode {
            id: AgentId("root".into()),
            kind: AgentKind::Root,
            parent: None,
            workspace_path: self.0.clone(),
            capabilities: Vec::new(),
            status: AgentStatus::Active,
            template_ref: None,
        }
    }
}

#[test]
fn resolver_and_nofollow_leaf_ops_refuse_symlinks_escaping_workspace_and_post_resolve_swaps() {
    let outer = tempfile::tempdir().unwrap();
    let outside_dir = outer.path().join("outside");
    let agent_ws = outer.path().join("agent_ws");
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::create_dir_all(agent_ws.join("sub")).unwrap();

    let outside_secret = outside_dir.join("secret.txt");
    std::fs::write(&outside_secret, b"sensitive-host-secret").unwrap();

    // 1. Pre-existing symlink inside `<agent_ws>` pointing outside `<agent_ws>` is refused by
    //    both `VirtualPathResolver` AND direct `nofollow_io` leaf calls.
    symlink(&outside_secret, agent_ws.join("escape_leaf.txt")).unwrap();
    symlink(&outside_dir, agent_ws.join("escape_dir")).unwrap();

    let resolver = DefaultVirtualPathResolver::new(
        agent_ws.clone(),
        Arc::new(SingleAgentTree(agent_ws.clone())),
    );
    assert!(resolver.resolve_read("root", "escape_leaf.txt").is_err());
    assert!(resolver.resolve_write("root", "escape_leaf.txt").is_err());
    assert!(resolver
        .resolve_read("root", "escape_dir/secret.txt")
        .is_err());
    assert!(resolver
        .resolve_write("root", "escape_dir/pwn.txt")
        .is_err());

    assert!(open_file_read_nofollow(Some(&agent_ws), &agent_ws.join("escape_leaf.txt")).is_err());
    assert!(atomic_write_nofollow(
        Some(&agent_ws),
        &agent_ws.join("escape_leaf.txt"),
        b"overwrite"
    )
    .is_err());
    assert!(unlink_file_nofollow(Some(&agent_ws), &agent_ws.join("escape_leaf.txt")).is_err());
    assert_eq!(
        std::fs::read(&outside_secret).unwrap(),
        b"sensitive-host-secret",
        "outside target must never be modified or unlinked"
    );

    // 2. Post-resolve TOCTOU simulation: `sub/` is a real directory when `resolve_write` /
    //    `resolve_read` succeeds, and a concurrent `OsSandbox` subprocess swaps `sub` into a
    //    symlink pointing to `outside_dir` BEFORE the leaf syscall executes!
    std::fs::write(agent_ws.join("sub/secret.txt"), b"inside").unwrap();
    let resolved_read = resolver.resolve_read("root", "sub/secret.txt").unwrap();
    let resolved_write = resolver.resolve_write("root", "sub/pwn.txt").unwrap();
    let resolved_dir = resolver.resolve_read("root", "sub").unwrap();

    // Concurrent swap: replace `agent_ws/sub` real dir with a symlink to `outside_dir`!
    std::fs::remove_dir_all(agent_ws.join("sub")).unwrap();
    symlink(&outside_dir, agent_ws.join("sub")).unwrap();

    // Every leaf operation MUST fail closed via `openat(..., O_NOFOLLOW)`!
    assert!(
        open_file_read_nofollow(Some(&agent_ws), &resolved_read).is_err(),
        "post-resolve directory symlink swap on read must be refused"
    );
    assert!(
        atomic_write_nofollow(Some(&agent_ws), &resolved_write, b"escaped!").is_err(),
        "post-resolve directory symlink swap on write must be refused"
    );
    assert!(
        unlink_file_nofollow(Some(&agent_ws), &resolved_read).is_err(),
        "post-resolve directory symlink swap on delete must be refused"
    );
    assert!(
        list_dir_nofollow(Some(&agent_ws), &resolved_dir, false, 128).is_err(),
        "post-resolve directory symlink swap on list must be refused"
    );
    assert!(
        matches!(
            mkdir_ensure_dir_nofollow(Some(&agent_ws), &resolved_dir.join("nested")),
            Err(FsError::PermissionDenied(_))
        ),
        "post-resolve directory symlink swap on mkdir must be refused"
    );

    assert!(!outside_dir.join("pwn.txt").exists());
    assert_eq!(
        std::fs::read(&outside_secret).unwrap(),
        b"sensitive-host-secret"
    );
}
