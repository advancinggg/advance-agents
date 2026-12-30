//! Composable Pack Runtime Primitives (`pack_composability`).
//!
//! Provides three general-purpose, vendor-neutral plugin composability primitives for the
//! `advance-agents` open-core runtime:
//! 1. **[`byok`] (`SharedProviderKeyring` & `PackTrustPolicy`)**: Declarative `byok.yaml`
//!    credential management (including repeatable multi-account profiles and cross-pack
//!    `shared_provider` keyring fallback gated by publisher trust domains or explicit grants).
//! 2. **[`capabilities`] (`CrossPackCapabilityRegistry`)**: Priority-ordered cross-pack capability
//!    registration & borrowing bus (supporting both async highest-priority resolution with
//!    anti-recursion exclusion and fast synchronous multi-pack context aggregation).
//! 3. **[`placement`] (`VaultPlacementBatchAssembler`)**: Deterministic unbound-entity deduplication
//!    (`<home>/.runtime/vault_placement.db`), workspace business-directory & child-Agent territory
//!    profiling (`VaultDirectoryProfile`), and single-turn batched context assembly handed to the
//!    workspace's existing Root or Territory Agent.

pub mod byok;
pub mod capabilities;
pub mod placement;

pub use byok::{
    PackByokField, PackByokGroup, PackByokManifest, PackByokPreflightSpec, PackTrustPolicy,
    QuotaQueryMode, StoredByokProfileMeta, DEFAULT_BYOK_PROFILE_ID,
};
pub use capabilities::{
    pack_capabilities_for_home, CapabilityQuery, CapabilityResponse, HomeCapabilityRegistry,
    PackCapabilityProvider, SyncPackCapabilityProvider,
};
pub use placement::{
    assemble_and_dispatch_unbound_entities, build_vault_directory_profile,
    infer_existing_aspect_folder, is_forbidden_bucket_directory, scan_vault_frontmatter_notes,
    ExistingAspectNoteSummary, PlacementBatchConfig, PlacementDispatchReport, ScannedVaultNote,
    UnboundVaultEntityCandidate, VaultDirectoryProfile, VaultFolderSummary, VaultPlacementLedger,
    VaultTerritorySummary,
};
