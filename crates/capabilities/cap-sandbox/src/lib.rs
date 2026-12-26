//! CONTRACT-251 — Deny-default macOS Seatbelt sandbox wall, disclaimed spawn, 4-part mark kill,
//! home multi-hardlink & mount checks, 4-sign relay detector, and pre-start probe.

pub mod fs_checks;
pub mod keeper;
pub mod mark;
pub mod probe;
pub mod profile;
pub mod relay;
pub mod spawn;

pub use fs_checks::{
    check_mounts_under_roots, is_along_home_dir, scan_homes_for_multi_hardlinks,
    validate_root_disjoint_from_homes, FsCheckError, HardlinkHit,
};
pub use keeper::{spawn_keeper, KeeperHandle};
pub use mark::{
    count_marked_processes, kill_marked_tree, list_marked_pids, SandboxMark, ALONG_SANDBOX_MARK_ENV,
};
pub use probe::{run_start_probe, ProbeSpec};
pub use profile::{
    generate_profile, GeneratedProfile, SandboxKind, SandboxNetworkRule, CREDENTIAL_DENY_NAMES,
};
pub use relay::{detect_local_relay, is_fake_ip_v4, RelayReport, RelaySign};
pub use spawn::{
    signal_spawned_process_group, spawn_disclaimed_null_stdio, spawn_program_sandboxed,
    spawn_sandboxed, try_wait_nonblocking, SpawnedChild, SpawnedPipes, StdioMode,
};

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("unsupported_platform: kernel sandbox wall requires macOS, Linux, or Windows")]
    UnsupportedPlatform,
    #[error("{0}")]
    ProcessForbidden(#[from] advance_shared_types::process_policy::ProcessForbidden),
    #[error("invalid_sandbox_parameter: {0}")]
    InvalidParameter(String),
    #[error("{0}")]
    FsCheck(#[from] FsCheckError),
    #[error("sandbox_spawn_failed: {0}")]
    SpawnFailed(String),
    #[error("sandbox_probe_failed: {0}")]
    ProbeFailed(String),
    #[error("io_error: {0}")]
    Io(#[from] std::io::Error),
}
