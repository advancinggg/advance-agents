//! Composable Zero-Trust Pack Microkernel Primitives (`pack_composability` `v0.1.115+`).
//!
//! Provides the open-core microkernel substrate for dynamic `.pack` plugins and zero-code MCP
//! bundles:
//! 1. **[`trust`] (`PqHybridPublisherTrustPolicy` & 4D Permission Cards)**: `Ed25519 + ML-DSA-65`
//!    (`alg: ed25519-mldsa65`) publisher trust domains (`@official`, `@publisher`, `local`) and
//!    transparent four-dimensional security summaries.
//! 2. **[`byok`] (`SharedProviderKeyring`)**: Declarative `byok.yaml` credential intake &
//!    trust-domain-scoped `shared_provider` keyring fallback.
//! 3. **[`egress`] (`HostBlindSigningProxy`)**: Outbound host allowlist, SSRF guard, and 8-scheme
//!    cryptographic blind-signing gateway (`Bearer`, `Template`, `Basic`, `HMAC-SHA256`,
//!    `AWS SigV4`, `Aliyun ACS3`, `Tencent TC3`) with zero plaintext key exposure to WASM.
//! 4. **[`signal_index`] (`UnifiedVaultSignalIndex`)**: Single host-managed SQLite WAL + FTS5
//!    causal signal table (`<home>/.runtime/vault_signals.db`) replacing synchronous callback buses.
//! 5. **[`slots`] (`SystemProviderSlots`)**: User-transparent, reorderable L0 system service slots
//!    (`market.quote/v1`, `media.asr/v1`, `web.search/v1`).
//! 6. **[`runtime_manifest`] & [`pack_db`] & [`mcp_import`]**: Declarative `templates/runtime.yaml`
//!    triggers/hooks, per-pack sandboxed SQLite WAL stores (`<home>/.runtime/packs/<pack>.db`),
//!    and zero-code `mcpServers` JSON -> `.pack` conversion.
//! 7. **[`placement`] (`VaultPlacementBatchAssembler`)**: Idempotent unbound-entity ledger
//!    (`<home>/.runtime/vault_placement.db`) and single-turn batched Agent placement prompts.

pub mod byok;
pub mod capabilities;
pub mod egress;
pub mod mcp_import;
pub mod oauth;
pub mod pack_db;
pub mod placement;
pub mod runtime_manifest;
pub mod signal_index;
pub mod slots;
pub mod trust;

pub use byok::{
    active_byok_secret_prefix, discover_installed_pack_dirs, resolve_effective_mcp_secret_slot,
    PackByokField, PackByokGroup, PackByokManifest, PackByokPreflightSpec, PackTrustPolicy,
    QuotaQueryMode, StoredByokProfileMeta, DEFAULT_BYOK_PROFILE_ID,
};
pub use capabilities::{
    pack_capabilities_for_home, CapabilityQuery, CapabilityResponse, HomeCapabilityRegistry,
    PackCapabilityProvider, SyncPackCapabilityProvider,
};
pub use egress::{
    execute_blind_signed_http, is_globally_routable_ip, BlindHttpRequest, BlindHttpResponse,
};
pub use mcp_import::{stage_mcp_servers_json_as_packs, GeneratedMcpPack};
pub use oauth::{
    disconnect_pack_oauth, ensure_fresh_pack_secret_async, get_pack_oauth_session_status,
    project_oauth_spec_view, refresh_expiring_oauth_tokens_for_home, start_pack_oauth_flow,
    OAuthFlowStatus, PackByokOAuthMode, PackByokOAuthSpec, StoredOAuthTokenMeta,
};
pub use pack_db::PackSandboxDb;
pub use placement::{
    assemble_and_dispatch_unbound_entities, build_vault_directory_profile,
    infer_existing_aspect_folder, is_forbidden_bucket_directory, scan_vault_frontmatter_notes,
    ExistingAspectNoteSummary, PlacementBatchConfig, PlacementDispatchReport, ScannedVaultNote,
    UnboundVaultEntityCandidate, VaultDirectoryProfile, VaultFolderSummary, VaultPlacementLedger,
    VaultTerritorySummary,
};
pub use runtime_manifest::{
    load_installed_runtime_manifest, BlindSignEncoding, BlindSignProfileSpec,
    ByokPreflightHookSpec, FrontmatterTriggerSpec, ImplementedSlotSpec, IntervalTriggerSpec,
    PackActionDecl, PackEgressDecl, PackHooksDecl, PackPermissionDecl, PackRuntimeManifest,
    PackSlotsDecl, PackTriggersDecl, StreamFramingKind, StreamTriggerSpec,
};
pub use signal_index::{CorrelatedSignalHit, IndexedVaultSignal, UnifiedVaultSignalIndex};
pub use slots::{
    invoke_system_slot, list_system_slots_status, load_slot_preferences, normalize_slot_id,
    register_home_native_slot_provider, register_native_slot_provider,
    register_wasm_pack_slot_executor, save_slot_preferences, SlotInvokeRequest, SlotInvokeResponse,
    SlotPreferenceRule, SlotPreferencesDoc, SlotProviderStatusEntry, SystemSlotProvider,
    SystemSlotStatusView, WasmPackSlotExecutor, CANONICAL_SYSTEM_SLOTS, SLOT_MARKET_QUOTE_V1,
    SLOT_MEDIA_ASR_V1, SLOT_WEB_SEARCH_V1,
};
pub use trust::{
    inspect_pack_permissions, verify_pack_dir_composite_key, PackCredentialPermissionItem,
    PackFourDimPermissions, PqHybridPublisherTrustPolicy, PublisherTrustBadge,
};
