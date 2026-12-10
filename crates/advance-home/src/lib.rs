//! CONTRACT-243 workspace-home first-open host library.
//!
//! Callable before any daemon or CONTRACT-210 embed exists. Never returns
//! provider key material.

#![deny(unsafe_code)]

pub mod cancel;
pub mod chatgpt_sign_in;
#[cfg(test)]
mod chatgpt_sign_in_tests;
pub mod connect;
pub mod contract;
pub mod create;
pub mod discovery;
pub mod display_name;
pub mod impls;
pub mod ports;
pub mod provider;
pub mod provider_admin;
pub mod recognize;
pub mod runtime_state;
pub mod scaffold;
pub mod secret_bytes;
pub mod secrets_mode;
pub mod sign_in_egress;

pub use cancel::CancelToken;
pub use chatgpt_sign_in::{
    ChatGptSignIn, ChatGptSignInConfig, ChatGptSignInPort, SignInClock, SignInModel, SignInRefusal,
    SignInStarted, SignInStatus, SignOutOutcome, SystemSignInClock, VerifyOutcome,
};
pub use connect::{
    FileAttachSource, GuardedFileAdoptPort, GuardedProcessLauncher, ProcessLauncher,
    SourceAdoptPort,
};
pub use contract::{
    AdoptError, AttachSession, ConnectError, ConnectedRuntime, CreateError, DisplayNameError,
    PreflightFail, PreflightPass, ProviderStatus, RecognizeClass, RuntimeState,
    WorkspaceHomeFirstOpen, WorkspaceHomeHandle,
};
pub use create::create_with_secrets_mode;
pub use discovery::{
    client_api_secret_path, read_client_api_secret, write_client_api_discovery,
    write_client_api_secret, ClientApiDiscovery,
};
pub use display_name::{TopLevelDisplayName, DISPLAY_NAME_KEY};
pub use impls::HostWorkspaceHome;
pub use ports::{
    AdoptPort, AttachTarget, GeneratePathPreflight, PreflightPort, RuntimeAttachSource,
    RuntimeLauncher,
};
pub use provider::{
    list_provider_entries, open_home_secret_store, remove_provider_entry, select_provider,
    upsert_provider_entry, ProviderWriteError, UpsertMode,
};
pub use runtime_state::{write_selected_provider, SelectedProvider};
pub use scaffold::{
    create_driver_bytes, current_create_driver_sha256, maybe_upgrade_default_driver,
    starter_for_mode, upgrade_default_drivers_under, write_recognizable_home,
    write_recognizable_home_with_mode, DriverUpgrade, SecretsMode, AGENT_CONFIG_STARTER,
    DEFAULT_DRIVER_LINEAGE, MINIMAL_STARTER,
};
pub use secret_bytes::SecretBytes;
pub use secrets_mode::{
    read_secrets_mode, rewrite_secrets_mode, SecretsModeChange, SecretsModeView,
    SecretsModeWriteError,
};
