//! advance-pack-manager — MODULE-018 pack-system.
//!
//! Slice A ships the foundation skeleton; Slice B extends with recursive deps,
//! admin approval prompt, workflow applier, and 5 concrete materializer methods.
//!
//! - pack.yaml manifest parser ([`PackManifest`]) + semver-range validation;
//!   pack.yaml integrity is enforced via step ④ admin approval review of
//!   `required-capabilities` + `trust-level` (signed-manifest scheme deferred to
//!   Slice C)
//! - 8-step install orchestrator ([`Installer`]) with [`InstallTraceSink`] audit
//!   hook. Slice B: recursive dependency install via [`DependencyResolver`] seam
//!   (Local-source deps; non-Local still `NotImplemented`).
//! - [`PackRegistry`] trait + [`InMemoryPackRegistry`] in-memory implementation
//!   with async no-arg `rescan()` populating from on-disk `.meta.yaml` via
//!   atomic read-build-swap. Slice B adds `find_installed_satisfying` helper
//!   for recursive-dep dedup.
//! - [`MaterializeAction`] trait + [`DefaultMaterializer`] concrete impl. Slice C
//!   shipped all 10 §19.3 materializer methods, one per content kind.
//! - [`InteractiveApproval`] stdin-driven [`ApprovalStrategy`] for the admin
//!   approval prompt (Slice B AC-07). Short-circuits on empty
//!   `required-capabilities`.
//! - [`WorkflowApplier`] static driver for workflow templates (Slice B AC-10).
//!   Drives 3 step types through [`WorkflowExecutor`] seam; resolves
//!   `secret-refs` through [`SecretStore`] seam.
//! - [`PackError`] taxonomy (27 variants — Slice D added `GitCloneFailed`,
//!   `TarballExtractFailed`, `RegistryFetchFailed` for the non-Local install
//!   source surface; Slice C added `ConstraintViolation`; Pack lane P1
//!   added `AlreadyInstalled`, `DependentsExist`, `UnknownRequiredCapability`;
//!   signing added `SignatureInvalid`; workflow compensation added `WorkflowStepFailed`; ADR
//!   2026-10-03 D3 added `ProcessForbidden`).
//! - Pack lane P1: [`Installer::new`]
//!   builder + [`NoopTraceSink`]; disk-truth `AlreadyInstalled` at step ③ (before
//!   checksum / approval); [`Installer::uninstall`] with `DependentsExist`
//!   refusal; a cross-process install lock ([`INSTALL_LOCK_FILENAME`]) held
//!   across steps ③→⑧; [`PackRegistry::provides`] enumeration; and the
//!   [`CatalogCheckedApproval`] decorator validating `required-capabilities`
//!   against a [`CapabilityCatalog`].
//! - [`RegistryClient`] async seam (Slice D AC-05) for `registry:name@version`
//!   source dispatch; ships `MockRegistryClient` test helper following the
//!   `RecordingTraceSink` visibility precedent. The production HTTPS client
//!   (`HttpsRegistryClient`) lives in the cli composition root
//!   (Pack lane P3); `list_versions` is a default method here.
//! - Pack lane P3: signed manifests
//!   ([`signature`] — `pack.sig` ed25519 over `pack.yaml`, `Installer::with_trust_roots`,
//!   `PackError::SignatureInvalid`, unsigned `trusted` claims downgraded and
//!   surfaced through [`ApprovalContext`]); git commit-SHA pins + slash refs +
//!   userinfo redaction ([`redact_userinfo`]); and the fd-relative
//!   [`fetch::copy_dir_no_symlinks_observed`] copy that closes the source-side
//!   symlink-swap TOCTOU window.
//! - Pack lane P2: workflow
//!   compensation (`WorkflowExecutor::{terminate_child, withdraw_component}` +
//!   `PackError::WorkflowStepFailed`); the `mcp-servers/{name}.yaml` schema
//!   ([`mcp_server_manifest`]); the STRUCTURED meta-schema extension merge
//!   ([`meta_schema_merge`]); and `materialize_channel_adapter` explicitly
//!   unsupported. The pack → subsystem bridges themselves
//!   (skills / presets / mcp / meta-schema / memory-seeds) and the production
//!   `WorkflowExecutor` / `SecretStore` / `DependencyResolver` implementations
//!   live in the cli composition root (`pack_bridges`, `pack_production`).

pub mod admin;
pub mod bundle;
pub mod catalog;
pub(crate) mod component_manifest;
pub mod deps;
pub mod error;
pub mod fetch;
pub mod install;
pub(crate) mod layout;
pub mod manifest;
pub mod materialize;
pub mod materialize_impl;
pub mod mcp_server_manifest;
pub mod meta;
pub mod meta_schema_merge;
pub mod registry;
pub mod registry_client;
pub mod signature;
pub mod source;
pub mod verify;
pub mod workflow;

pub use admin::InteractiveApproval;
pub use bundle::{bundle_pack, BundleReport};
pub use catalog::{CapabilityCatalog, CatalogCheckedApproval, StaticCapabilityCatalog};
pub use deps::DependencyResolver;
pub use error::PackError;
pub use fetch::FetchContext;
pub use install::{
    ApprovalContext, ApprovalStrategy, AutoApprove, AutoReject, InstallStep, InstallTraceSink,
    Installer, NoopTraceSink, PackInstallReport, PackUninstallReport, RecordingTraceSink,
    RejectUnlessTrivial, DEFAULT_FETCH_TIMEOUT, INSTALL_LOCK_FILENAME,
    PACK_REGISTRY_RELOADED_EVENT, PACK_UNINSTALLED_EVENT,
};
pub use manifest::{
    ChecksumAlgo, PackChecksums, PackDependency, PackManifest, PackProvides, TrustLevel,
};
pub use materialize::{GrantId, MaterializeAction, McpServerId, WorkflowContext, WorkflowReport};
pub use materialize_impl::DefaultMaterializer;
pub use mcp_server_manifest::{
    parse_mcp_server_manifest, parse_mcp_server_manifest_str, parse_mcp_server_origin_str,
    McpServerManifest, McpServerOrigin, McpTransportDecl, MAX_MCP_SERVER_YAML_BYTES,
};
pub use meta::{MetaIndex, MetaPackEntry, MetaScope};
pub use meta_schema_merge::{
    merge_meta_schema_extension_file, merge_meta_schema_extension_file_with, MetaSchemaMergeError,
    MetaSchemaMergeReport, MAX_META_SCHEMA_YAML_BYTES,
};
pub use registry::{
    path_for_kind, ComponentKind, ComponentManifest, InMemoryPackRegistry, NamespaceResolver,
    PackComponentResolution, PackMetadata, PackProvideEntry, PackRegistry, PackResolution,
};
pub use registry_client::{MockRegistryClient, RegistryClient};
pub use signature::{
    composite_pubkey_fingerprint_hex, public_key_hex, sign_pack_yaml, verify_pack_sig_document,
    verify_pack_signature, PACK_COMPOSITE_PUBKEY_LEN, PACK_COMPOSITE_SIG_LEN,
    PACK_SIGNING_SEED_LEN, PACK_SIG_ALG, PACK_SIG_FILENAME,
};
pub use source::{is_commit_sha, parse_source, redact_userinfo, SourceRef};
pub use verify::verify_checksums;
pub use workflow::{
    SecretStore, SecretValue, TriggerEventBody, WorkflowApplier, WorkflowExecutor, WorkflowStep,
    WorkflowTemplate, WorkflowTrigger,
};
