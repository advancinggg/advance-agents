//! Generic Cross-Pack Capability Borrowing Registry (`CrossPackCapabilityRegistry`).
//!
//! Enables decoupled capability sharing across installed packs without direct inter-pack code
//! coupling or bypassing `.md` Frontmatter entity ownership:
//! - Any pack or runtime extension can register an async [`PackCapabilityProvider`] (for example
//!   `"market.quote"` at priority `100` / `90` / `50`) or a fast synchronous
//!   [`SyncPackCapabilityProvider`] (for example `"watch.signal_context"` local SQLite FTS5
//!   correlation).
//! - Consumers query by `capability_id` with an optional `exclude_packs` anti-recursion list,
//!   either resolving the highest-priority non-None response (`query_highest_priority`) or
//!   collecting responses across all providers (`collect_all_sync`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityQuery {
    pub capability_id: String,
    pub target_key: String,
    #[serde(default)]
    pub payload: Value,
    /// Pack names to skip during resolution (prevents mutual recursion when two packs both
    /// provide and consume the same capability family).
    #[serde(default)]
    pub exclude_packs: Vec<String>,
}

impl CapabilityQuery {
    pub fn new(capability_id: impl Into<String>, target_key: impl Into<String>) -> Self {
        Self {
            capability_id: capability_id.into(),
            target_key: target_key.into(),
            payload: Value::Null,
            exclude_packs: Vec::new(),
        }
    }

    pub fn with_payload(mut self, payload: Value) -> Self {
        self.payload = payload;
        self
    }

    pub fn excluding_packs<I, S>(mut self, packs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.exclude_packs = packs.into_iter().map(Into::into).collect();
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityResponse {
    pub provider_id: String,
    pub source_pack: String,
    pub priority: u8,
    pub data: Value,
}

#[async_trait]
pub trait PackCapabilityProvider: Send + Sync {
    fn provider_id(&self) -> &str;
    fn source_pack(&self) -> &str;
    fn capability_id(&self) -> &str;
    /// Higher priority (`0..=255`) is attempted first during `query_highest_priority`.
    fn priority(&self) -> u8 {
        50
    }

    async fn invoke(&self, home: &Path, query: &CapabilityQuery) -> Option<CapabilityResponse>;
}

pub trait SyncPackCapabilityProvider: Send + Sync {
    fn provider_id(&self) -> &str;
    fn source_pack(&self) -> &str;
    fn capability_id(&self) -> &str;
    fn priority(&self) -> u8 {
        50
    }

    fn invoke_sync(&self, home: &Path, query: &CapabilityQuery) -> Option<CapabilityResponse>;
}

#[derive(Default)]
struct CapabilityStore {
    async_providers: Vec<Arc<dyn PackCapabilityProvider>>,
    sync_providers: Vec<Arc<dyn SyncPackCapabilityProvider>>,
}

fn global_store() -> &'static RwLock<CapabilityStore> {
    static STORE: OnceLock<RwLock<CapabilityStore>> = OnceLock::new();
    STORE.get_or_init(|| RwLock::new(CapabilityStore::default()))
}

fn home_registries() -> &'static RwLock<HashMap<PathBuf, Arc<RwLock<CapabilityStore>>>> {
    static HOMES: OnceLock<RwLock<HashMap<PathBuf, Arc<RwLock<CapabilityStore>>>>> =
        OnceLock::new();
    HOMES.get_or_init(|| RwLock::new(HashMap::new()))
}

fn canonical_or_owned(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Register a process-wide async capability provider shared across all Homes in this process.
pub fn register_global_capability_provider(provider: Arc<dyn PackCapabilityProvider>) {
    let mut guard = global_store()
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    guard
        .async_providers
        .retain(|p| p.provider_id() != provider.provider_id());
    guard.async_providers.push(provider);
    guard.async_providers.sort_by(|a, b| {
        b.priority()
            .cmp(&a.priority())
            .then_with(|| a.provider_id().cmp(b.provider_id()))
    });
}

/// Register a process-wide synchronous capability provider shared across all Homes in this process.
pub fn register_global_sync_capability_provider(provider: Arc<dyn SyncPackCapabilityProvider>) {
    let mut guard = global_store()
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    guard
        .sync_providers
        .retain(|p| p.provider_id() != provider.provider_id());
    guard.sync_providers.push(provider);
    guard.sync_providers.sort_by(|a, b| {
        b.priority()
            .cmp(&a.priority())
            .then_with(|| a.provider_id().cmp(b.provider_id()))
    });
}

/// Home-scoped capability handle exposed via [`crate::api::ComposeCx::pack_capabilities`].
/// Queries transparently merge per-Home providers with process-wide global providers.
#[derive(Clone)]
pub struct HomeCapabilityRegistry {
    home: PathBuf,
    local: Arc<RwLock<CapabilityStore>>,
}

pub fn pack_capabilities_for_home(home: &Path) -> HomeCapabilityRegistry {
    let key = canonical_or_owned(home);
    let local = {
        let guard = home_registries()
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard.get(&key).cloned()
    };
    let local = match local {
        Some(existing) => existing,
        None => {
            let mut w = home_registries()
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            Arc::clone(
                w.entry(key.clone())
                    .or_insert_with(|| Arc::new(RwLock::new(CapabilityStore::default()))),
            )
        }
    };
    HomeCapabilityRegistry { home: key, local }
}

impl HomeCapabilityRegistry {
    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn register_provider(&self, provider: Arc<dyn PackCapabilityProvider>) {
        let mut guard = self.local.write().unwrap_or_else(PoisonError::into_inner);
        guard
            .async_providers
            .retain(|p| p.provider_id() != provider.provider_id());
        guard.async_providers.push(provider);
        guard.async_providers.sort_by(|a, b| {
            b.priority()
                .cmp(&a.priority())
                .then_with(|| a.provider_id().cmp(b.provider_id()))
        });
    }

    pub fn register_sync_provider(&self, provider: Arc<dyn SyncPackCapabilityProvider>) {
        let mut guard = self.local.write().unwrap_or_else(PoisonError::into_inner);
        guard
            .sync_providers
            .retain(|p| p.provider_id() != provider.provider_id());
        guard.sync_providers.push(provider);
        guard.sync_providers.sort_by(|a, b| {
            b.priority()
                .cmp(&a.priority())
                .then_with(|| a.provider_id().cmp(b.provider_id()))
        });
    }

    /// Query matching async providers in descending `priority` order and return the first `Some`
    /// response, skipping any provider whose `source_pack` is listed in `query.exclude_packs`.
    pub async fn query_highest_priority(
        &self,
        query: &CapabilityQuery,
    ) -> Option<CapabilityResponse> {
        let candidates = self.matching_async_providers(&query.capability_id, &query.exclude_packs);
        for provider in candidates {
            if let Some(resp) = provider.invoke(&self.home, query).await {
                return Some(resp);
            }
        }
        None
    }

    /// Invoke all matching synchronous providers in descending `priority` order and collect all
    /// `Some` responses (ideal for cross-pack signal / causal attribution context aggregation).
    pub fn collect_all_sync(&self, query: &CapabilityQuery) -> Vec<CapabilityResponse> {
        let candidates = self.matching_sync_providers(&query.capability_id, &query.exclude_packs);
        let mut out = Vec::new();
        for provider in candidates {
            if let Some(resp) = provider.invoke_sync(&self.home, query) {
                out.push(resp);
            }
        }
        out
    }

    fn matching_async_providers(
        &self,
        capability_id: &str,
        exclude_packs: &[String],
    ) -> Vec<Arc<dyn PackCapabilityProvider>> {
        let mut merged: Vec<Arc<dyn PackCapabilityProvider>> = Vec::new();
        {
            let lg = self.local.read().unwrap_or_else(PoisonError::into_inner);
            for p in &lg.async_providers {
                if p.capability_id() == capability_id
                    && !exclude_packs.iter().any(|ex| ex == p.source_pack())
                {
                    merged.push(Arc::clone(p));
                }
            }
        }
        {
            let gg = global_store()
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            for p in &gg.async_providers {
                if p.capability_id() == capability_id
                    && !exclude_packs.iter().any(|ex| ex == p.source_pack())
                    && !merged.iter().any(|m| m.provider_id() == p.provider_id())
                {
                    merged.push(Arc::clone(p));
                }
            }
        }
        merged.sort_by(|a, b| {
            b.priority()
                .cmp(&a.priority())
                .then_with(|| a.provider_id().cmp(b.provider_id()))
        });
        merged
    }

    fn matching_sync_providers(
        &self,
        capability_id: &str,
        exclude_packs: &[String],
    ) -> Vec<Arc<dyn SyncPackCapabilityProvider>> {
        let mut merged: Vec<Arc<dyn SyncPackCapabilityProvider>> = Vec::new();
        {
            let lg = self.local.read().unwrap_or_else(PoisonError::into_inner);
            for p in &lg.sync_providers {
                if p.capability_id() == capability_id
                    && !exclude_packs.iter().any(|ex| ex == p.source_pack())
                {
                    merged.push(Arc::clone(p));
                }
            }
        }
        {
            let gg = global_store()
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            for p in &gg.sync_providers {
                if p.capability_id() == capability_id
                    && !exclude_packs.iter().any(|ex| ex == p.source_pack())
                    && !merged.iter().any(|m| m.provider_id() == p.provider_id())
                {
                    merged.push(Arc::clone(p));
                }
            }
        }
        merged.sort_by(|a, b| {
            b.priority()
                .cmp(&a.priority())
                .then_with(|| a.provider_id().cmp(b.provider_id()))
        });
        merged
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct DummyQuoteProvider {
        id: &'static str,
        pack: &'static str,
        prio: u8,
        price: Option<f64>,
    }

    #[async_trait]
    impl PackCapabilityProvider for DummyQuoteProvider {
        fn provider_id(&self) -> &str {
            self.id
        }
        fn source_pack(&self) -> &str {
            self.pack
        }
        fn capability_id(&self) -> &str {
            "test.quote"
        }
        fn priority(&self) -> u8 {
            self.prio
        }
        async fn invoke(&self, _home: &Path, _q: &CapabilityQuery) -> Option<CapabilityResponse> {
            self.price.map(|p| CapabilityResponse {
                provider_id: self.id.to_string(),
                source_pack: self.pack.to_string(),
                priority: self.prio,
                data: json!({ "price": p }),
            })
        }
    }

    #[tokio::test]
    async fn resolves_highest_priority_and_honors_anti_recursion_exclusions() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let reg = pack_capabilities_for_home(tmp.path());
        reg.register_provider(Arc::new(DummyQuoteProvider {
            id: "public-feed",
            pack: "market",
            prio: 50,
            price: Some(100.0),
        }));
        reg.register_provider(Arc::new(DummyQuoteProvider {
            id: "realtime-desk",
            pack: "desk",
            prio: 90,
            price: Some(101.5),
        }));

        let best = reg
            .query_highest_priority(&CapabilityQuery::new("test.quote", "us:AAPL"))
            .await
            .expect("best quote");
        assert_eq!(best.provider_id, "realtime-desk");
        assert_eq!(best.data["price"], json!(101.5));

        let fallback = reg
            .query_highest_priority(
                &CapabilityQuery::new("test.quote", "us:AAPL").excluding_packs(["desk"]),
            )
            .await
            .expect("fallback quote");
        assert_eq!(fallback.provider_id, "public-feed");
        assert_eq!(fallback.data["price"], json!(100.0));
    }
}
