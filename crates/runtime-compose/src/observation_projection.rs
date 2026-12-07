//! CONTRACT-219 composition for EventBus observation output.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use advance_event_bus::{Event, ObservationProjection, ObservationProjector};
use advance_scheduler::sensitive_params::RegistrySensitiveParamProvider;
use advance_shared_types::contract218_previsible::{
    AgentPublicationResult, PrevisibleProofIssuerRole,
};
use advance_shared_types::observation_identity::{
    AgentObservationIdentityRegistrar, AuthenticatedObservationSourceHandle, HostEmitterId,
    HostObservationIdentityRegistrar, IssuedObservationSourceHandle, ObservationIdentityAuthority,
    ObservationIdentityClaims, ObservationIdentityClass, ObservationIdentityPersistenceSealer,
    PersistedObservationBinding, PersistedObservationIdentity, SensitiveParamCatalog,
    SensitiveParamCatalogError, SensitiveParamSnapshot, SourceBindingDigest,
    TrustedObservationIdentity,
};
use advance_shared_types::sensitive_observation::{
    BoundObservationDocument, CanonicalCapParam, CanonicalContainerDeclaration,
    CanonicalContainerKind, ObservationAssociationRoleFactory, ObservationAssociationRoleParts,
    ObservationDocument, ObservationEventAssociationIssuer, ObservationNode,
    ObservationPathSegment, ObservationProviderDtoAssociationIssuer, ObservationSchemaDocumentKind,
    ObservationSchemaManifest, ObservationSchemaRoot, RedactionDisposition,
    SensitiveObservationRedactor, STRUCTURAL_EVENT_SCHEMA_ID, STRUCTURAL_PROVIDER_SCHEMA_ID,
};
use cap_http::DefaultSensitiveObservationRedactor;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::observation_carriers::ObservationCarrierStore;

const LEGACY3_RESULT_SCHEMA: &str = "advance.run-completed.legacy3-sensitive.v1";
pub const LEGACY3_HISTORY_SCHEMA: &str = "advance.client.history.legacy3.v1";
pub const LEGACY3_PENDING_GRANT_SCHEMA: &str = "advance.client.pending-grant.legacy3.v1";
pub const EMPTY_PARAMS_PENDING_GRANT_SCHEMA: &str = "advance.client.pending-grant.empty-params.v1";

const PENDING_SINGLE_PARAM_KEYS: &[&str] = &[
    "read-paths",
    "write-paths",
    "allowlist",
    "targets",
    "max-fanout",
    "max-depth",
    "spawn-child",
    "spawn-sub",
    "models",
    "max-tokens-per-call",
    "names",
    "ids",
    "servers",
    "tool-patterns",
    "allowed-actions",
    "max-active-skills",
];

const PENDING_FS_PARAM_KEYS: &[&str] = &["read-paths", "write-paths"];
const UNKNOWN_C219_SOURCE: &str = "unknown C219 observation source";
const TRANSIENT_BUSY_BACKOFF: std::time::Duration = std::time::Duration::from_millis(1);
const TRANSIENT_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const STALE_HYDRATION_RECEIPT_RETRIES: usize = 32;

fn with_c218_io_gate<T>(
    io_gate: &std::sync::Mutex<()>,
    provider: &RegistrySensitiveParamProvider,
    mut op: impl FnMut() -> Result<T, SensitiveParamCatalogError>,
) -> Result<T, SensitiveParamCatalogError> {
    let mut run = || {
        let _guard = io_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match op() {
            Err(SensitiveParamCatalogError::StorageUnavailable) if provider.is_ready() => {}
            other => return other,
        }
        let deadline = std::time::Instant::now() + TRANSIENT_BUSY_TIMEOUT;
        loop {
            std::thread::sleep(TRANSIENT_BUSY_BACKOFF);
            match op() {
                Err(SensitiveParamCatalogError::StorageUnavailable)
                    if provider.is_ready() && std::time::Instant::now() < deadline => {}
                other => return other,
            }
        }
    };
    if tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
    {
        tokio::task::block_in_place(run)
    } else {
        run()
    }
}

struct RetryingObservationAuthority {
    provider: Arc<RegistrySensitiveParamProvider>,
    io_gate: Arc<std::sync::Mutex<()>>,
}

impl ObservationIdentityAuthority for RetryingObservationAuthority {
    fn mint_live_identity(
        &self,
        source: &AuthenticatedObservationSourceHandle,
    ) -> Result<TrustedObservationIdentity, SensitiveParamCatalogError> {
        self.provider.mint_live_identity(source)
    }

    fn rehydrate_persisted_identity(
        &self,
        persisted: &PersistedObservationIdentity,
    ) -> Result<TrustedObservationIdentity, SensitiveParamCatalogError> {
        with_c218_io_gate(&self.io_gate, &self.provider, || {
            self.provider.rehydrate_persisted_identity(persisted)
        })
    }

    fn verify_persisted_binding(
        &self,
        identity: &TrustedObservationIdentity,
        persisted: &PersistedObservationIdentity,
        observed: &PersistedObservationBinding,
    ) -> Result<SensitiveParamSnapshot, SensitiveParamCatalogError> {
        with_c218_io_gate(&self.io_gate, &self.provider, || {
            self.provider
                .verify_persisted_binding(identity, persisted, observed)
        })
    }

    fn resolve_retained_source_binding(
        &self,
        digest: &SourceBindingDigest,
    ) -> Result<ObservationIdentityClaims, SensitiveParamCatalogError> {
        self.provider.resolve_retained_source_binding(digest)
    }
}

/// Production C219 boundary. The non-clone issuer and sealed redactor stay in
/// this object; callers can only refresh authenticated sources or request an
/// EventBus projection.
pub struct Contract219EventProjector {
    provider: Arc<RegistrySensitiveParamProvider>,
    io_gate: Arc<std::sync::Mutex<()>>,
    ready_issuer: Arc<PrevisibleProofIssuerRole>,
    event_issuer: Arc<ObservationEventAssociationIssuer>,
    provider_issuer: Arc<ObservationProviderDtoAssociationIssuer>,
    redactor: Arc<SensitiveObservationRedactor>,
    carrier_store: Arc<ObservationCarrierStore>,
    sources: RwLock<HashMap<String, IssuedObservationSourceHandle>>,
}

impl std::fmt::Debug for Contract219EventProjector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Contract219EventProjector(<sealed C218/C219 authority>)")
    }
}

impl Contract219EventProjector {
    pub async fn build(
        provider: Arc<RegistrySensitiveParamProvider>,
        ready_issuer: Arc<PrevisibleProofIssuerRole>,
        boot_id: [u8; 16],
        carrier_store: Arc<ObservationCarrierStore>,
    ) -> Result<Arc<Self>, String> {
        let mut association_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(association_key.as_mut());
        if association_key.as_ref() == &[0; 32] {
            return Err("CSPRNG returned a zero CONTRACT-219 association key".to_owned());
        }
        let roles =
            ObservationAssociationRoleFactory::new_at_composition(association_key, boot_id, {
                let mut schemas = vec![
                    legacy3_result_schema()?,
                    legacy3_history_schema()?,
                    legacy3_pending_grant_schema()?,
                    empty_params_pending_grant_schema()?,
                ];
                for key in PENDING_SINGLE_PARAM_KEYS {
                    schemas.push(single_param_pending_grant_schema(key)?);
                }
                schemas.push(multi_param_pending_grant_schema(PENDING_FS_PARAM_KEYS)?);
                schemas
            })
            .map_err(|error| format!("construct CONTRACT-219 roles: {error}"))?
            .split_once()
            .map_err(|error| format!("split CONTRACT-219 roles: {error}"))?;
        let ObservationAssociationRoleParts {
            event_issuer,
            provider_issuer,
            verifier,
            provider: association_provider,
        } = roles;

        let io_gate = Arc::new(std::sync::Mutex::new(()));
        let catalog: Arc<dyn SensitiveParamCatalog> = provider.clone();
        let authority: Arc<dyn ObservationIdentityAuthority> =
            Arc::new(RetryingObservationAuthority {
                provider: provider.clone(),
                io_gate: Arc::clone(&io_gate),
            });
        let redactor = DefaultSensitiveObservationRedactor::new(catalog, authority)
            .bind(association_provider, verifier)
            .map_err(|error| format!("bind CONTRACT-219 redactor: {error}"))?;
        let projector = Arc::new(Self {
            provider,
            io_gate,
            ready_issuer,
            event_issuer: Arc::new(event_issuer),
            provider_issuer: Arc::new(provider_issuer),
            redactor: Arc::new(redactor),
            carrier_store,
            sources: RwLock::new(HashMap::new()),
        });

        for emitter in [
            HostEmitterId::Runtime,
            HostEmitterId::RetentionSweeper,
            HostEmitterId::PackManager,
        ] {
            with_c218_io_gate(&projector.io_gate, &projector.provider, || {
                projector.provider.register_host(emitter)
            })
            .map_err(|error| format!("register C219 host {emitter:?}: {error:?}"))?;
        }
        projector.refresh_sources().await?;
        Ok(projector)
    }

    pub fn redactor(&self) -> Arc<SensitiveObservationRedactor> {
        Arc::clone(&self.redactor)
    }

    /// Reconstruct a persisted authority carrier and bind a typed public
    /// history document. Authority is still verified only by the sealed
    /// redactor; decoding here grants no capability.
    pub fn bind_persisted_history(
        &self,
        carrier: &[u8],
        envelope: ObservationNode,
        payload: ObservationNode,
    ) -> Result<BoundObservationDocument, String> {
        let persisted = PersistedObservationIdentity::decode_unverified_canonical(carrier)
            .map_err(|error| format!("decode C218 history carrier: {error:?}"))?;
        let observed = persisted.persisted_binding();
        let document = self
            .event_issuer
            .stamp_persisted_event(
                &persisted,
                &observed,
                LEGACY3_HISTORY_SCHEMA,
                envelope,
                payload,
            )
            .map_err(|error| format!("stamp C219 history document: {error}"))?;
        self.event_issuer
            .bind_persisted_event(persisted, observed, document)
            .map_err(|error| format!("bind C219 history document: {error}"))
    }

    /// Bind one CONTRACT-123 pending-grant DTO to the exact caller identity.
    pub fn bind_pending_grant(
        &self,
        exact_caller_id: &str,
        root: ObservationNode,
    ) -> Result<BoundObservationDocument, String> {
        let schema = pending_grant_schema_for(&root)?;
        let identity = self.mint_live_identity_for(exact_caller_id)?;
        let (subject, document) = self
            .provider_issuer
            .stamp_live_provider_dto(identity, &schema, root)
            .map_err(|error| format!("stamp C219 pending-grant DTO: {error}"))?;
        self.provider_issuer
            .bind_live_provider_dto(subject, document)
            .map_err(|error| format!("bind C219 pending-grant DTO: {error}"))
    }

    /// Bind a grant mutation result DTO (structural provider schema).
    pub fn bind_grant_result(
        &self,
        subject_id: Option<&str>,
        root: ObservationNode,
    ) -> Result<BoundObservationDocument, String> {
        let identity = match subject_id {
            Some(exact) => match self.mint_live_identity_for(exact) {
                Ok(identity) => identity,
                Err(error) if error == UNKNOWN_C219_SOURCE => {
                    self.mint_live_identity_for(HostEmitterId::Runtime.canonical_id())?
                }
                Err(error) => return Err(error),
            },
            None => self.mint_live_identity_for(HostEmitterId::Runtime.canonical_id())?,
        };
        let (subject, document) = self
            .provider_issuer
            .stamp_live_provider_dto(identity, STRUCTURAL_PROVIDER_SCHEMA_ID, root)
            .map_err(|error| format!("stamp C219 grant-result DTO: {error}"))?;
        self.provider_issuer
            .bind_live_provider_dto(subject, document)
            .map_err(|error| format!("bind C219 grant-result DTO: {error}"))
    }

    /// Fail closed unless `exact_id` is a live hydrated observation source.
    pub fn require_live_source(&self, exact_id: &str) -> Result<(), String> {
        self.mint_live_identity_for(exact_id).map(|_| ())
    }

    /// CONTRACT-218 source-binding digest for a live hydrated identity.
    pub fn live_source_binding_digest(&self, exact_id: &str) -> Result<[u8; 32], String> {
        let identity = self.mint_live_identity_for(exact_id)?;
        let claims = identity.claims_for_persistence();
        let digest = SourceBindingDigest::for_claims(&claims)
            .map_err(|error| format!("source binding digest: {error:?}"))?;
        Ok(*digest.as_bytes())
    }

    /// Register the root agent of a composition before its first event.
    ///
    /// The registration is durable: once a composition of the home has registered and
    /// published the root agent, hydration in [`Self::build`] re-issues its source for every
    /// later composition of that home, whether another composition in this process or a
    /// restart of `advance start` in a new process. The root agent is then a live agent
    /// already and that registration is reused, since a second registration of a live identity
    /// conflicts with it. Any other id goes through [`Self::register_agent`], so an id that a
    /// live source of another class holds fails closed there.
    pub(crate) async fn register_root_agent(&self, exact_agent_id: &str) -> Result<(), String> {
        let live_agent = self
            .mint_live_identity_for(exact_agent_id)
            .is_ok_and(|identity| {
                identity.claims_for_persistence().expected_class == ObservationIdentityClass::Agent
            });
        if live_agent {
            return Ok(());
        }
        self.register_agent(exact_agent_id).await
    }

    /// Register and publish a live agent identity before its first event. The
    /// provider's journal makes a repeated operation/id pair idempotent.
    pub async fn register_agent(&self, exact_agent_id: &str) -> Result<(), String> {
        let operation_id = format!("contract219-agent-{}", uuid::Uuid::new_v4().simple());
        with_c218_io_gate(&self.io_gate, &self.provider, || {
            self.provider
                .begin_agent_registration(&operation_id, exact_agent_id)
        })
        .map_err(|error| format!("begin C219 agent registration: {error:?}"))?;
        let activation = with_c218_io_gate(&self.io_gate, &self.provider, || {
            self.provider.activate_agent_unpublished(&operation_id)
        })
        .map_err(|error| format!("activate C219 agent identity: {error:?}"))?;
        let receipts = self
            .ready_issuer
            .issue_composition_ready_receipts(&activation)
            .map_err(|error| format!("collect C219 ready receipts: {error:?}"))?;
        let ready = self
            .ready_issuer
            .issue_ready_proof(&activation, receipts)
            .map_err(|error| format!("issue C219 ready proof: {error:?}"))?;
        {
            let _guard = self
                .io_gate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut result = self.provider.publish_agent_activation(activation, ready);
            loop {
                result = match result {
                    AgentPublicationResult::Published(_) => break,
                    AgentPublicationResult::Rejected(_) => {
                        return Err("C219 agent publication was rejected".to_owned())
                    }
                    AgentPublicationResult::OutcomeUnknown(recovery) => {
                        self.provider.recover_agent_publication(recovery)
                    }
                };
            }
        }
        self.refresh_sources().await
    }

    pub async fn refresh_sources(&self) -> Result<(), String> {
        let mut issued_sources = None;
        for attempt in 0..STALE_HYDRATION_RECEIPT_RETRIES {
            let receipt = self
                .provider
                .issue_completed_hydration_receipt()
                .await
                .map_err(|error| format!("issue C218 hydration receipt: {error}"))?;
            match with_c218_io_gate(&self.io_gate, &self.provider, || {
                self.provider.reissue_boot_sources(&receipt)
            }) {
                Ok(issued) => {
                    issued_sources = Some(issued);
                    break;
                }
                Err(SensitiveParamCatalogError::StaleIdentity)
                    if attempt + 1 < STALE_HYDRATION_RECEIPT_RETRIES
                        && self.provider.is_ready() =>
                {
                    continue;
                }
                Err(error) => {
                    return Err(format!("reissue C218 observation sources: {error:?}"));
                }
            }
        }
        let issued = issued_sources.ok_or_else(|| {
            "reissue C218 observation sources: StaleIdentity after retry budget".to_owned()
        })?;
        let mut next = HashMap::with_capacity(issued.len());
        for source in issued {
            if next
                .insert(source.canonical_id().to_owned(), source)
                .is_some()
            {
                return Err("duplicate C218 source id during hydration".to_owned());
            }
        }
        *self
            .sources
            .write()
            .map_err(|_| "C219 source table lock is poisoned".to_owned())? = next;
        Ok(())
    }

    fn mint_live_identity_for(
        &self,
        exact_id: &str,
    ) -> Result<advance_shared_types::observation_identity::TrustedObservationIdentity, String>
    {
        let sources = self
            .sources
            .read()
            .map_err(|_| "C219 source table lock is poisoned".to_owned())?;
        if let Some(source) = sources.get(exact_id) {
            return self
                .provider
                .mint_live_identity(source.handle())
                .map_err(|error| format!("mint C218 live identity: {error:?}"));
        }
        if let Some(bare) = exact_id.strip_prefix("agent:") {
            if let Some(source) = sources.get(bare) {
                let identity = self
                    .provider
                    .mint_live_identity(source.handle())
                    .map_err(|error| format!("mint C218 live identity: {error:?}"))?;
                if identity.claims_for_persistence().expected_class
                    == ObservationIdentityClass::Agent
                {
                    return Ok(identity);
                }
            }
        }
        Err(UNKNOWN_C219_SOURCE.to_owned())
    }

    fn project_bound(&self, event: &Event) -> Result<Event, String> {
        let identity = self.mint_live_identity_for(&event.agent_id)?;

        let canonical_event = serde_json::to_vec(event)
            .map_err(|error| format!("encode safe event digest: {error}"))?;
        let safe_digest: [u8; 32] = Sha256::digest(canonical_event).into();
        let persisted_binding =
            PersistedObservationBinding::new(event.id.clone(), event.id.clone(), safe_digest)
                .map_err(|error| format!("construct C218 persisted binding: {error:?}"))?;
        let persisted = with_c218_io_gate(&self.io_gate, &self.provider, || {
            self.provider
                .seal_persisted_identity(&identity, &persisted_binding)
        })
        .map_err(|error| format!("seal C218 persisted identity: {error:?}"))?;

        let (schema, payload) = if let Some(payload) = legacy3_payload_node(&event.payload) {
            (LEGACY3_RESULT_SCHEMA, payload)
        } else {
            (STRUCTURAL_EVENT_SCHEMA_ID, json_to_node(&event.payload)?)
        };
        let envelope_value = event_envelope_value(event)?;
        let envelope = json_to_node(&envelope_value)?;
        let (lease, document) = self
            .event_issuer
            .stamp_live_event(identity, schema, envelope, payload)
            .map_err(|error| format!("stamp C219 live event: {error}"))?;
        let bound = self
            .event_issuer
            .bind_live_final_event(&lease, safe_digest, document)
            .map_err(|error| format!("bind C219 live event: {error}"))?;
        match self.redactor.redact_bound_observation(bound) {
            RedactionDisposition::Redacted(document) => {
                let projected = event_from_document(event, document)?;
                self.carrier_store
                    .put(&event.id, persisted.canonical_bytes())
                    .map_err(|error| format!("persist C218 observation carrier: {error}"))?;
                Ok(projected)
            }
            RedactionDisposition::Blocked { reason } => {
                Err(format!("C219 redaction blocked: {reason:?}"))
            }
        }
    }
}

impl ObservationProjector for Contract219EventProjector {
    fn project(&self, event: &Event) -> ObservationProjection {
        match self.project_bound(event) {
            Ok(projected) if projected == *event => ObservationProjection::Unchanged,
            Ok(projected) => ObservationProjection::Redacted(projected),
            Err(_) => ObservationProjection::Blocked,
        }
    }
}

fn legacy3_result_schema() -> Result<ObservationSchemaManifest, String> {
    let member = |name: &str| ObservationPathSegment::Member(name.to_owned());
    let named = |path: Vec<ObservationPathSegment>, keys: &[&str]| {
        CanonicalContainerDeclaration::new(
            ObservationSchemaRoot::EventPayload,
            path,
            CanonicalContainerKind::NamedParams,
            keys.iter().map(|value| (*value).to_owned()).collect(),
        )
        .map_err(|error| format!("construct C219 named schema declaration: {error}"))
    };
    let cap = CanonicalContainerDeclaration::new(
        ObservationSchemaRoot::EventPayload,
        vec![member("result"), member("cap_params")],
        CanonicalContainerKind::CapParams,
        vec!["api_key".to_owned(), "id".to_owned()],
    )
    .map_err(|error| format!("construct C219 cap schema declaration: {error}"))?;
    ObservationSchemaManifest::new(
        LEGACY3_RESULT_SCHEMA.to_owned(),
        ObservationSchemaDocumentKind::Event,
        vec![
            named(
                vec![member("result"), member("named_params")],
                &["api_key", "event_type", "id", "run_id"],
            )?,
            named(
                vec![
                    member("result"),
                    member("nested"),
                    ObservationPathSegment::Index(0),
                    member("named_params"),
                ],
                &["api_key"],
            )?,
            cap,
        ],
    )
    .map_err(|error| format!("construct C219 event schema: {error}"))
}

fn legacy3_history_schema() -> Result<ObservationSchemaManifest, String> {
    ObservationSchemaManifest::new(
        LEGACY3_HISTORY_SCHEMA.to_owned(),
        ObservationSchemaDocumentKind::Event,
        vec![CanonicalContainerDeclaration::new(
            ObservationSchemaRoot::EventPayload,
            vec![ObservationPathSegment::Member("params".to_owned())],
            CanonicalContainerKind::CapParams,
            vec![
                "api_key".to_owned(),
                "event_type".to_owned(),
                "id".to_owned(),
                "run_id".to_owned(),
            ],
        )
        .map_err(|error| format!("construct C219 history schema declaration: {error}"))?],
    )
    .map_err(|error| format!("construct C219 history schema: {error}"))
}

fn empty_params_pending_grant_schema() -> Result<ObservationSchemaManifest, String> {
    ObservationSchemaManifest::new(
        EMPTY_PARAMS_PENDING_GRANT_SCHEMA.to_owned(),
        ObservationSchemaDocumentKind::ProviderDto,
        vec![CanonicalContainerDeclaration::new(
            ObservationSchemaRoot::ProviderRoot,
            vec![ObservationPathSegment::Member("params".to_owned())],
            CanonicalContainerKind::CapParams,
            Vec::new(),
        )
        .map_err(|error| format!("construct C219 empty-params schema declaration: {error}"))?],
    )
    .map_err(|error| format!("construct C219 empty-params pending-grant schema: {error}"))
}

fn pending_single_param_schema_id(key: &str) -> String {
    format!("advance.client.pending-grant.params.{key}.v1")
}

fn pending_multi_param_schema_id(keys: &[&str]) -> String {
    format!("advance.client.pending-grant.params.{}.v1", keys.join("."))
}

fn cap_params_pending_grant_schema(
    id: String,
    keys: &[&str],
) -> Result<ObservationSchemaManifest, String> {
    ObservationSchemaManifest::new(
        id,
        ObservationSchemaDocumentKind::ProviderDto,
        vec![CanonicalContainerDeclaration::new(
            ObservationSchemaRoot::ProviderRoot,
            vec![ObservationPathSegment::Member("params".to_owned())],
            CanonicalContainerKind::CapParams,
            keys.iter().map(|key| (*key).to_owned()).collect(),
        )
        .map_err(|error| format!("construct C219 pending-grant declaration {keys:?}: {error}"))?],
    )
    .map_err(|error| format!("construct C219 pending-grant schema {keys:?}: {error}"))
}

fn single_param_pending_grant_schema(key: &str) -> Result<ObservationSchemaManifest, String> {
    cap_params_pending_grant_schema(pending_single_param_schema_id(key), &[key])
}

fn multi_param_pending_grant_schema(keys: &[&str]) -> Result<ObservationSchemaManifest, String> {
    cap_params_pending_grant_schema(pending_multi_param_schema_id(keys), keys)
}

fn pending_grant_schema_for(root: &ObservationNode) -> Result<String, String> {
    let ObservationNode::Object(fields) = root else {
        return Err("pending-grant root must be an object".to_owned());
    };
    let params = fields
        .iter()
        .find(|(key, _)| key == "params")
        .map(|(_, value)| value)
        .ok_or_else(|| "pending-grant root missing params".to_owned())?;
    match params {
        ObservationNode::Null => Ok(STRUCTURAL_PROVIDER_SCHEMA_ID.to_owned()),
        ObservationNode::CanonicalCapParams(values) if values.is_empty() => {
            Ok(EMPTY_PARAMS_PENDING_GRANT_SCHEMA.to_owned())
        }
        ObservationNode::CanonicalCapParams(values)
            if values.len() == 1 && values[0].key == "api_key" =>
        {
            Ok(LEGACY3_PENDING_GRANT_SCHEMA.to_owned())
        }
        ObservationNode::CanonicalCapParams(values)
            if values.len() == 1 && PENDING_SINGLE_PARAM_KEYS.contains(&values[0].key.as_str()) =>
        {
            Ok(pending_single_param_schema_id(&values[0].key))
        }
        ObservationNode::CanonicalCapParams(values)
            if values.len() == PENDING_FS_PARAM_KEYS.len()
                && values
                    .iter()
                    .map(|value| value.key.as_str())
                    .eq(PENDING_FS_PARAM_KEYS.iter().copied()) =>
        {
            Ok(pending_multi_param_schema_id(PENDING_FS_PARAM_KEYS))
        }
        _ => Err("pending-grant params are not a registered C219 shape".to_owned()),
    }
}

fn legacy3_pending_grant_schema() -> Result<ObservationSchemaManifest, String> {
    ObservationSchemaManifest::new(
        LEGACY3_PENDING_GRANT_SCHEMA.to_owned(),
        ObservationSchemaDocumentKind::ProviderDto,
        vec![CanonicalContainerDeclaration::new(
            ObservationSchemaRoot::ProviderRoot,
            vec![ObservationPathSegment::Member("params".to_owned())],
            CanonicalContainerKind::CapParams,
            vec!["api_key".to_owned()],
        )
        .map_err(|error| format!("construct C219 pending-grant schema declaration: {error}"))?],
    )
    .map_err(|error| format!("construct C219 pending-grant schema: {error}"))
}

fn legacy3_payload_node(payload: &serde_json::Value) -> Option<ObservationNode> {
    let mut root = json_to_node(payload).ok()?;
    let ObservationNode::Object(root_members) = &mut root else {
        return None;
    };
    let result = member_mut(root_members, "result")?;
    let ObservationNode::Object(result_members) = result else {
        return None;
    };

    let named = member_mut(result_members, "named_params")?;
    let ObservationNode::Object(named_members) = named else {
        return None;
    };
    if member_keys(named_members) != ["api_key", "event_type", "id", "run_id"] {
        return None;
    }
    *named = ObservationNode::CanonicalNamedParams(std::mem::take(named_members));

    let nested = member_mut(result_members, "nested")?;
    let ObservationNode::Array(nested_values) = nested else {
        return None;
    };
    let ObservationNode::Object(first_nested) = nested_values.get_mut(0)? else {
        return None;
    };
    let nested_named = member_mut(first_nested, "named_params")?;
    let ObservationNode::Object(nested_named_members) = nested_named else {
        return None;
    };
    if member_keys(nested_named_members) != ["api_key"] {
        return None;
    }
    *nested_named = ObservationNode::CanonicalNamedParams(std::mem::take(nested_named_members));

    let cap = member_mut(result_members, "cap_params")?;
    let ObservationNode::Array(cap_values) = cap else {
        return None;
    };
    let mut canonical = Vec::with_capacity(cap_values.len());
    for value in std::mem::take(cap_values) {
        let ObservationNode::Object(mut fields) = value else {
            return None;
        };
        let key = match take_member(&mut fields, "key")? {
            ObservationNode::String(value) => value,
            _ => return None,
        };
        let value = take_member(&mut fields, "value")?;
        if !fields.is_empty() {
            return None;
        }
        canonical.push(CanonicalCapParam { key, value });
    }
    canonical.sort_by(|left, right| left.key.as_bytes().cmp(right.key.as_bytes()));
    if canonical
        .iter()
        .map(|entry| entry.key.as_str())
        .collect::<Vec<_>>()
        != ["api_key", "id"]
    {
        return None;
    }
    *cap = ObservationNode::CanonicalCapParams(canonical);
    Some(root)
}

fn event_envelope_value(event: &Event) -> Result<serde_json::Value, String> {
    let mut value = serde_json::to_value(event)
        .map_err(|error| format!("encode C219 event envelope: {error}"))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| "Event did not encode as an object".to_owned())?;
    object.remove("payload");
    Ok(value)
}

fn event_from_document(original: &Event, document: ObservationDocument) -> Result<Event, String> {
    let (_, payload) = document
        .event_parts()
        .ok_or_else(|| "C219 redactor returned a non-event document".to_owned())?;
    let mut event = original.clone();
    event.payload = node_to_json(payload)?;
    Ok(event)
}

fn json_to_node(value: &serde_json::Value) -> Result<ObservationNode, String> {
    Ok(match value {
        serde_json::Value::Null => ObservationNode::Null,
        serde_json::Value::Bool(value) => ObservationNode::Bool(*value),
        serde_json::Value::Number(value) => ObservationNode::Number(value.to_string()),
        serde_json::Value::String(value) => ObservationNode::String(value.clone()),
        serde_json::Value::Array(values) => ObservationNode::Array(
            values
                .iter()
                .map(json_to_node)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        serde_json::Value::Object(values) => {
            let mut members = values
                .iter()
                .map(|(key, value)| Ok((key.clone(), json_to_node(value)?)))
                .collect::<Result<Vec<_>, String>>()?;
            members.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
            ObservationNode::Object(members)
        }
    })
}

fn node_to_json(node: &ObservationNode) -> Result<serde_json::Value, String> {
    Ok(match node {
        ObservationNode::Null => serde_json::Value::Null,
        ObservationNode::Bool(value) => serde_json::Value::Bool(*value),
        ObservationNode::Number(value) => serde_json::from_str(value)
            .map_err(|error| format!("decode canonical C219 number: {error}"))?,
        ObservationNode::String(value) => serde_json::Value::String(value.clone()),
        ObservationNode::Array(values) => serde_json::Value::Array(
            values
                .iter()
                .map(node_to_json)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        ObservationNode::Object(values) | ObservationNode::CanonicalNamedParams(values) => {
            let mut object = serde_json::Map::new();
            for (key, value) in values {
                if object.insert(key.clone(), node_to_json(value)?).is_some() {
                    return Err("duplicate key in C219 redacted output".to_owned());
                }
            }
            serde_json::Value::Object(object)
        }
        ObservationNode::CanonicalCapParams(values) => serde_json::Value::Array(
            values
                .iter()
                .map(|entry| {
                    Ok(serde_json::json!({
                        "key": entry.key,
                        "value": node_to_json(&entry.value)?,
                    }))
                })
                .collect::<Result<Vec<_>, String>>()?,
        ),
    })
}

fn member_mut<'a>(
    members: &'a mut [(String, ObservationNode)],
    name: &str,
) -> Option<&'a mut ObservationNode> {
    members
        .iter_mut()
        .find_map(|(key, value)| (key == name).then_some(value))
}

fn take_member(
    members: &mut Vec<(String, ObservationNode)>,
    name: &str,
) -> Option<ObservationNode> {
    let index = members.iter().position(|(key, _)| key == name)?;
    Some(members.remove(index).1)
}

fn member_keys<const N: usize>(members: &[(String, ObservationNode)]) -> [&str; N] {
    std::array::from_fn(|index| {
        members
            .get(index)
            .map(|entry| entry.0.as_str())
            .unwrap_or("")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use advance_scheduler::registry::ComponentRegistry;
    use advance_scheduler::types::ComponentSubmitConfig;
    use advance_scheduler::{ComponentSubmitApi, InMemoryComponentSubmitApi};
    use advance_shared_types::component::ComponentType;

    use crate::contract218_bootstrap::bootstrap_contract218;

    /// The root agent's registration is reused only when its id is a live agent: an id that a
    /// live component holds is not taken for the root agent, and registering it fails closed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn root_agent_reuses_only_a_live_agent() {
        let workspace = tempfile::tempdir().expect("workspace");
        let registry = Arc::new(
            ComponentRegistry::open_in(workspace.path(), "components.db")
                .await
                .expect("registry"),
        );
        let runtime = bootstrap_contract218(workspace.path(), registry)
            .await
            .expect("bootstrap");
        let projector = Contract219EventProjector::build(
            Arc::clone(&runtime.provider),
            Arc::clone(&runtime.ready_issuer),
            runtime.boot_id,
            Arc::new(ObservationCarrierStore::open(workspace.path()).expect("carrier store")),
        )
        .await
        .expect("projector");
        InMemoryComponentSubmitApi::new()
            .with_observation_provider(
                Arc::clone(&runtime.provider),
                Arc::clone(&runtime.ready_issuer),
            )
            .submit_component(
                "root",
                ComponentSubmitConfig {
                    id: "held-by-a-component".to_owned(),
                    component_type: ComponentType::Task,
                    binary: Vec::new(),
                    capabilities: Vec::new(),
                    output_dir: None,
                    trigger: None,
                    restart_policy: None,
                    delay: None,
                    initial_grants: None,
                    preset: None,
                    retry: None,
                    sensitive_params: Vec::new(),
                },
            )
            .await
            .expect("anchored component admission");
        projector.refresh_sources().await.expect("source refresh");
        projector
            .require_live_source("held-by-a-component")
            .expect("the component is a live source");

        assert!(
            projector
                .register_root_agent("held-by-a-component")
                .await
                .is_err(),
            "a live component's id is not taken for the root agent"
        );
        projector
            .register_root_agent("root-agent")
            .await
            .expect("a new root agent registers");
        projector
            .register_root_agent("root-agent")
            .await
            .expect("the live root agent's registration is reused");

        // Events emitted under colon-prefixed routing IDs (`agent:<bare>`) — such as
        // `context.assembled`, `task.created`, and `task.routed` — resolve to the live
        // bare agent identity and project cleanly, while `agent:<component>` fails closed.
        for event_type in ["context.assembled", "task.created", "task.routed"] {
            let ev = Event::observability(
                event_type,
                "agent:root-agent",
                serde_json::json!({ "task_id": "t-1", "tokens": 42 }),
                None,
            );
            match projector.project(&ev) {
                ObservationProjection::Unchanged => {}
                ObservationProjection::Redacted(projected) => {
                    assert_eq!(projected.agent_id, "agent:root-agent");
                    assert_eq!(projected.event_type, event_type);
                }
                ObservationProjection::Blocked => {
                    panic!("expected {event_type} under agent:root-agent to project cleanly")
                }
            }
        }

        let spoofed = Event::observability(
            "context.assembled",
            "agent:held-by-a-component",
            serde_json::json!({}),
            None,
        );
        assert!(
            matches!(projector.project(&spoofed), ObservationProjection::Blocked),
            "colon-prefixed lookup must reject non-Agent C218 sources"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_live_event_projection_and_history_verification_never_drop_events() {
        let workspace = tempfile::tempdir().expect("workspace");
        let registry = Arc::new(
            ComponentRegistry::open_in(workspace.path(), "components.db")
                .await
                .expect("registry"),
        );
        let runtime = bootstrap_contract218(workspace.path(), registry)
            .await
            .expect("bootstrap");
        let carriers =
            Arc::new(ObservationCarrierStore::open(workspace.path()).expect("carrier store"));
        let projector = Contract219EventProjector::build(
            Arc::clone(&runtime.provider),
            Arc::clone(&runtime.ready_issuer),
            runtime.boot_id,
            Arc::clone(&carriers),
        )
        .await
        .expect("projector");
        projector
            .register_root_agent("root-agent")
            .await
            .expect("register root");

        let mut seed =
            Event::observability("run.created", "root-agent", serde_json::json!({}), None);
        seed.run_id = Some("run-seed".to_owned());
        assert!(matches!(
            projector.project(&seed),
            ObservationProjection::Unchanged | ObservationProjection::Redacted(_)
        ));
        let seed_carrier = carriers
            .get(&seed.id)
            .expect("read seed carrier")
            .expect("seed carrier persisted");

        let mut tasks = Vec::new();
        for w in 0..4usize {
            let writer_projector = Arc::clone(&projector);
            tasks.push(tokio::spawn(async move {
                for i in 0..20usize {
                    let mut ev = Event::observability(
                        "run.round_completed",
                        "root-agent",
                        serde_json::json!({
                            "iteration": (w * 20 + i + 1) as u32,
                            "token_used": 0u64,
                            "cost_usd": 0.0f64,
                            "decision": "continue-allowed",
                        }),
                        None,
                    );
                    ev.run_id = Some(format!("run-{w}-{i}"));
                    match writer_projector.project(&ev) {
                        ObservationProjection::Unchanged | ObservationProjection::Redacted(_) => {}
                        ObservationProjection::Blocked => {
                            panic!(
                                "concurrent live event {w}-{i} must not be blocked by lock contention"
                            )
                        }
                    }
                }
            }));

            let reader_projector = Arc::clone(&projector);
            let redactor = reader_projector.redactor();
            let carrier = seed_carrier.clone();
            tasks.push(tokio::task::spawn_blocking(move || {
                for _ in 0..20usize {
                    let payload = ObservationNode::Object(vec![
                        (
                            "event_id".to_owned(),
                            ObservationNode::String("seed".to_owned()),
                        ),
                        (
                            "kind".to_owned(),
                            ObservationNode::String("run.created".to_owned()),
                        ),
                        (
                            "occurred_at".to_owned(),
                            ObservationNode::String("2026-12-06T00:00:00Z".to_owned()),
                        ),
                        (
                            "params".to_owned(),
                            ObservationNode::CanonicalCapParams(vec![
                                CanonicalCapParam {
                                    key: "api_key".to_owned(),
                                    value: ObservationNode::String("[REDACTED]".to_owned()),
                                },
                                CanonicalCapParam {
                                    key: "event_type".to_owned(),
                                    value: ObservationNode::String("[REDACTED]".to_owned()),
                                },
                                CanonicalCapParam {
                                    key: "id".to_owned(),
                                    value: ObservationNode::String("[REDACTED]".to_owned()),
                                },
                                CanonicalCapParam {
                                    key: "run_id".to_owned(),
                                    value: ObservationNode::String("[REDACTED]".to_owned()),
                                },
                            ]),
                        ),
                        (
                            "summary".to_owned(),
                            ObservationNode::String("observability event".to_owned()),
                        ),
                    ]);
                    let bound = reader_projector
                        .bind_persisted_history(
                            &carrier,
                            ObservationNode::Object(Vec::new()),
                            payload,
                        )
                        .expect("bind history");
                    match redactor.redact_bound_observation(bound) {
                        RedactionDisposition::Redacted(_) => {}
                        RedactionDisposition::Blocked { reason } => {
                            panic!("concurrent history verification blocked: {reason:?}")
                        }
                    }
                }
            }));
        }

        for t in tasks {
            t.await.expect("task panicked");
        }
    }
}
