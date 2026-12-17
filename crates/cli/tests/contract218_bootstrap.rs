use std::sync::Arc;
use std::time::Duration;

use advance_cli::contract218_bootstrap::bootstrap_contract218;
use advance_cli::observation_carriers::ObservationCarrierStore;
use advance_cli::observation_projection::Contract219EventProjector;
use advance_event_bus::{
    Event, EventBus, EventBusConfig, ObservationProjection, ObservationProjector,
};
use advance_scheduler::registry::ComponentRegistry;
use advance_shared_types::observation_identity::HostEmitterId;
use advance_shared_types::traits::EventBusEmit;
use futures::StreamExt;
use tokio_tungstenite::tungstenite::Message;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_bootstrap_opens_fresh_and_restarts_from_anchored_custody() {
    let workspace = tempfile::tempdir().expect("workspace");
    let registry = Arc::new(
        ComponentRegistry::open_in(workspace.path(), "components.db")
            .await
            .expect("registry"),
    );

    let first = bootstrap_contract218(workspace.path(), Arc::clone(&registry))
        .await
        .expect("fresh bootstrap");
    first
        .provider
        .issue_completed_hydration_receipt()
        .await
        .expect("fresh provider is hydrated");
    let first_boot = first.boot_id;
    drop(first);
    drop(registry);

    let reopened_registry = Arc::new(
        ComponentRegistry::open_in(workspace.path(), "components.db")
            .await
            .expect("reopened registry"),
    );
    let reopened = bootstrap_contract218(workspace.path(), reopened_registry)
        .await
        .expect("restart bootstrap");
    reopened
        .provider
        .issue_completed_hydration_receipt()
        .await
        .expect("restarted provider is hydrated");
    assert_ne!(reopened.boot_id, first_boot, "each boot must mint a new id");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anchored_component_source_drives_sealed_structural_projection() {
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
    projector
        .register_agent_with_sensitive_params(
            "legacy3-sensitive",
            vec![
                "api_key".to_owned(),
                "id".to_owned(),
                "event_type".to_owned(),
                "run_id".to_owned(),
            ],
        )
        .await
        .expect("anchored agent admission");

    let event = Event::observability(
        "run.completed",
        "legacy3-sensitive",
        serde_json::json!({
            "result": {
                "named_params": {
                    "api_key": "legacy3-raw-secret-7f3a",
                    "id": "legacy3-raw-secret-7f3a",
                    "event_type": "legacy3-raw-secret-7f3a",
                    "run_id": "legacy3-raw-secret-7f3a"
                },
                "nested": [{"named_params": {"api_key": "legacy3-raw-secret-7f3a"}}],
                "cap_params": [
                    {"key": "api_key", "value": "legacy3-raw-secret-7f3a"},
                    {"key": "id", "value": "legacy3-raw-secret-7f3a"}
                ]
            }
        }),
        None,
    );
    let original_id = event.id.clone();
    let projected = match projector.project(&event) {
        ObservationProjection::Redacted(projected) => projected,
        _ => panic!("sensitive event must produce a redacted projection"),
    };
    let rendered = serde_json::to_string(&projected).expect("projected JSON");
    assert!(!rendered.contains("legacy3-raw-secret-7f3a"));
    assert_eq!(projected.id, original_id, "structural envelope id survives");
    assert_eq!(projected.event_type, "run.completed");
    assert_eq!(
        projected.payload["result"]["named_params"]["api_key"],
        "[REDACTED]"
    );
    assert_eq!(
        projected.payload["result"]["nested"][0]["named_params"]["api_key"],
        "[REDACTED]"
    );
    assert_eq!(
        projected.payload["result"]["cap_params"][0]["value"],
        "[REDACTED]"
    );

    let unknown = Event::observability("run.completed", "unknown", serde_json::json!({}), None);
    assert!(matches!(
        projector.project(&unknown),
        ObservationProjection::Blocked
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restarted_known_empty_agent_and_all_hosts_reach_every_eventbus_sink() {
    let workspace = tempfile::tempdir().expect("workspace");
    let trigger_root = workspace.path().join(".triggers");
    std::fs::create_dir_all(&trigger_root).unwrap();

    let first_registry = Arc::new(
        ComponentRegistry::open_in(&trigger_root, "components.db")
            .await
            .expect("first registry"),
    );
    let first = bootstrap_contract218(workspace.path(), Arc::clone(&first_registry))
        .await
        .expect("first boot");
    let first_boot = first.boot_id;
    drop(first);
    drop(first_registry);

    let restarted_registry = Arc::new(
        ComponentRegistry::open_in(&trigger_root, "components.db")
            .await
            .expect("restarted registry"),
    );
    let restarted = bootstrap_contract218(workspace.path(), restarted_registry)
        .await
        .expect("restarted boot");
    assert_ne!(restarted.boot_id, first_boot);

    let carriers = Arc::new(
        ObservationCarrierStore::open(workspace.path()).expect("observation carrier store"),
    );
    let projector = Contract219EventProjector::build(
        Arc::clone(&restarted.provider),
        Arc::clone(&restarted.ready_issuer),
        restarted.boot_id,
        Arc::clone(&carriers),
    )
    .await
    .expect("restarted projector");
    projector
        .register_agent("ordinary-agent")
        .await
        .expect("ordinary known-empty agent");

    let jsonl_dir = workspace.path().join("events-jsonl");
    let database_path = workspace.path().join("events.db");
    let mut config = EventBusConfig::new(jsonl_dir.clone(), database_path.clone());
    config.websocket_addr = "127.0.0.1:0".parse().unwrap();
    config.observation_projector = Some(Arc::clone(&projector) as Arc<dyn ObservationProjector>);
    let bus = EventBus::new(config).await.expect("EventBus");
    let address = bus.server_addr().expect("EventBus address");
    let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://{address}/events"))
        .await
        .expect("EventBus WebSocket");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sources = [
        "ordinary-agent",
        HostEmitterId::Runtime.canonical_id(),
        HostEmitterId::RetentionSweeper.canonical_id(),
        HostEmitterId::PackManager.canonical_id(),
    ];
    let event_ids: Vec<String> = sources
        .iter()
        .enumerate()
        .map(|(index, source)| {
            let id = format!("known-empty-restart-{index}");
            let mut event = Event::observability(
                "runtime.identity_probe",
                (*source).to_owned(),
                serde_json::json!({"source": source, "known_empty": true}),
                None,
            );
            event.id = id.clone();
            bus.emit(event);
            id
        })
        .collect();

    let websocket = tokio::time::timeout(Duration::from_secs(3), async {
        let mut rendered = String::new();
        while !event_ids.iter().all(|id| rendered.contains(id)) {
            match socket.next().await {
                Some(Ok(Message::Text(text))) => rendered.push_str(&text),
                Some(Ok(_)) => {}
                Some(Err(error)) => panic!("EventBus WebSocket error: {error}"),
                None => panic!("EventBus WebSocket closed"),
            }
        }
        rendered
    })
    .await
    .expect("all known-empty WebSocket frames");

    let mut persisted = false;
    for _ in 0..100 {
        let connection = rusqlite::Connection::open(&database_path).unwrap();
        let count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM events WHERE id LIKE 'known-empty-restart-%'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        if count == event_ids.len() as i64 {
            persisted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(persisted, "all known-empty events must reach SQLite");

    let mut jsonl = String::new();
    for _ in 0..100 {
        jsonl = std::fs::read_dir(&jsonl_dir)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
            .collect();
        if event_ids.iter().all(|id| jsonl.contains(id)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for id in &event_ids {
        assert!(websocket.contains(id), "WebSocket omitted {id}");
        assert!(jsonl.contains(id), "JSONL omitted {id}");
        assert!(
            carriers.get(id).unwrap().is_some(),
            "C218 carrier omitted {id}"
        );
    }

    // Unknown and forged reserved identities are blocked before every sink.
    for (id, source) in [
        ("blocked-unknown", "unknown-observer"),
        ("blocked-forged-host", "__sys:forged"),
    ] {
        let mut event = Event::observability(
            "runtime.identity_probe",
            source.to_owned(),
            serde_json::json!({"must": "not project"}),
            None,
        );
        event.id = id.to_owned();
        bus.emit(event);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    let connection = rusqlite::Connection::open(&database_path).unwrap();
    let blocked: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM events WHERE id LIKE 'blocked-%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(blocked, 0);
    assert!(carriers.get("blocked-unknown").unwrap().is_none());
    assert!(carriers.get("blocked-forged-host").unwrap().is_none());

    bus.shutdown().await;
}

/// An agent registered in one boot is live again after a restart: the restarted projector's
/// hydration re-issues its source, so registering it a second time conflicts (why a restart
/// of `advance start` reuses its root agent's registration) and its events still reach the
/// sinks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_registered_before_a_restart_is_live_and_projects_after_it() {
    let workspace = tempfile::tempdir().expect("workspace");
    let trigger_root = workspace.path().join(".triggers");
    std::fs::create_dir_all(&trigger_root).unwrap();

    let first_registry = Arc::new(
        ComponentRegistry::open_in(&trigger_root, "components.db")
            .await
            .expect("first registry"),
    );
    let first = bootstrap_contract218(workspace.path(), Arc::clone(&first_registry))
        .await
        .expect("first boot");
    let first_boot = first.boot_id;
    let first_carriers = Arc::new(
        ObservationCarrierStore::open(workspace.path()).expect("first observation carrier store"),
    );
    let first_projector = Contract219EventProjector::build(
        Arc::clone(&first.provider),
        Arc::clone(&first.ready_issuer),
        first.boot_id,
        first_carriers,
    )
    .await
    .expect("first projector");
    first_projector
        .register_agent("root-agent")
        .await
        .expect("the first boot registers the agent");
    drop(first_projector);
    drop(first);
    drop(first_registry);

    let restarted_registry = Arc::new(
        ComponentRegistry::open_in(&trigger_root, "components.db")
            .await
            .expect("restarted registry"),
    );
    let restarted = bootstrap_contract218(workspace.path(), restarted_registry)
        .await
        .expect("restarted boot");
    assert_ne!(restarted.boot_id, first_boot);
    let carriers = Arc::new(
        ObservationCarrierStore::open(workspace.path()).expect("observation carrier store"),
    );
    let projector = Contract219EventProjector::build(
        Arc::clone(&restarted.provider),
        Arc::clone(&restarted.ready_issuer),
        restarted.boot_id,
        Arc::clone(&carriers),
    )
    .await
    .expect("restarted projector");
    projector
        .require_live_source("root-agent")
        .expect("hydration re-issued the agent registered before the restart");
    assert!(
        projector.register_agent("root-agent").await.is_err(),
        "a second registration of the live agent conflicts with it"
    );

    let database_path = workspace.path().join("events.db");
    let mut config =
        EventBusConfig::new(workspace.path().join("events-jsonl"), database_path.clone());
    config.websocket_addr = "127.0.0.1:0".parse().unwrap();
    config.observation_projector = Some(Arc::clone(&projector) as Arc<dyn ObservationProjector>);
    let bus = EventBus::new(config).await.expect("EventBus");
    let mut event = Event::observability(
        "runtime.identity_probe",
        "root-agent".to_owned(),
        serde_json::json!({"source": "root-agent", "known_empty": true}),
        None,
    );
    event.id = "registered-before-restart".to_owned();
    bus.emit(event);

    let mut persisted = false;
    for _ in 0..100 {
        let connection = rusqlite::Connection::open(&database_path).unwrap();
        let count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM events WHERE id = 'registered-before-restart'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        if count == 1 {
            persisted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        persisted,
        "the agent's event must reach SQLite after the restart"
    );
    assert!(
        carriers.get("registered-before-restart").unwrap().is_some(),
        "C218 carrier omitted the agent's event"
    );

    bus.shutdown().await;
}

fn convert_stopped_home_to_anchored_v1(
    workspace: &std::path::Path,
    insert_legacy_cron_component: bool,
) {
    use advance_cli::contract218_anchor::{
        FilePlatformMonotonicAnchorStore, FilePlatformMonotonicRecord, HmacPlatformAnchorSeal,
        HmacRegistryManifestSeal,
    };
    use advance_scheduler::observation_anchor::{
        RegistryAnchorMutation, RegistryAnchorTransaction, RegistryAnchorTuple,
        RegistryDatabaseCommitProof, RegistryHeadContext,
    };
    use advance_scheduler::registry::downgrade_v2_database_to_exact_v1_for_test;
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    let canonical_workspace = std::fs::canonicalize(workspace).expect("canonical workspace");
    let trigger_root = canonical_workspace.join(".triggers");
    let canonical_triggers = std::fs::canonicalize(&trigger_root).expect("canonical .triggers");
    let db_path = canonical_triggers.join("components.db");

    let (previous_tuple, v1_state_root) =
        downgrade_v2_database_to_exact_v1_for_test(&db_path, insert_legacy_cron_component)
            .expect("downgrade stopped v2 DB to exact v1 schema");

    let conn = rusqlite::Connection::open(&db_path).expect("open downgraded v1 DB");
    let (marker_root_vec, manifest_key_epoch): (Vec<u8>, i64) = conn
        .query_row(
            "SELECT current_marker_root,current_manifest_key_epoch
             FROM observation_registry_head_context WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read v1 head context");
    let marker_root: [u8; 32] = marker_root_vec.try_into().expect("32-byte marker root");
    let head_context = RegistryHeadContext::unchanged(marker_root, manifest_key_epoch as u32)
        .expect("valid v1 head context");

    let workspace_key = hex::encode(Sha256::digest(
        canonical_workspace.to_string_lossy().as_bytes(),
    ));
    let platform = std::env::temp_dir()
        .join("advance-agents-contract218-platform")
        .join(workspace_key);
    let master_vec =
        std::fs::read(platform.join("contract218.host-master")).expect("read host-master");
    let master = Zeroizing::new(
        <[u8; 32]>::try_from(master_vec.as_slice()).expect("32-byte host-master key"),
    );
    let record = Arc::new(
        FilePlatformMonotonicRecord::open(platform.join("contract218.platform-record"))
            .expect("open platform record"),
    );
    let selector = Arc::new(
        HmacPlatformAnchorSeal::consume_platform_key(1, master.clone()).expect("selector seal"),
    );
    let manifest = Arc::new(
        HmacRegistryManifestSeal::consume_host_master_keys(vec![(1, master)])
            .expect("manifest seal"),
    );
    let anchor = FilePlatformMonotonicAnchorStore::acquire(
        &platform,
        &canonical_triggers,
        record,
        selector,
        manifest,
    )
    .expect("acquire external anchor");

    let next_postimage = RegistryAnchorTuple {
        registry_instance: previous_tuple.registry_instance,
        sequence: previous_tuple.sequence + 1,
        head: [0; 32],
        state_root: v1_state_root,
        keyring_root: previous_tuple.keyring_root,
        role_allocation_root: previous_tuple.role_allocation_root,
        migration_digest: previous_tuple.migration_digest,
    };
    let mutation = RegistryAnchorMutation::fixture_for_test(
        &anchor,
        previous_tuple,
        next_postimage,
        head_context,
        8,
        [0x71; 32],
    )
    .expect("construct v1 anchor fixture mutation");
    let proof =
        RegistryDatabaseCommitProof::fixture_for_test(&anchor, &mutation).expect("commit proof");
    let v1_tuple = mutation.next().clone();
    let prepared = anchor.prepare_current(mutation).expect("prepare_current");
    conn.execute(
        "INSERT INTO observation_identity_ledger
            (singleton,registry_instance_id,committed_sequence,committed_head_digest,
             committed_state_root,committed_keyring_root,
             committed_role_allocation_root,migration_digest)
         VALUES (1,?1,?2,?3,?4,?5,?6,?7)
         ON CONFLICT(singleton) DO UPDATE SET
            registry_instance_id=excluded.registry_instance_id,
            committed_sequence=excluded.committed_sequence,
            committed_head_digest=excluded.committed_head_digest,
            committed_state_root=excluded.committed_state_root,
            committed_keyring_root=excluded.committed_keyring_root,
            committed_role_allocation_root=excluded.committed_role_allocation_root,
            migration_digest=excluded.migration_digest",
        rusqlite::params![
            v1_tuple.registry_instance.as_slice(),
            v1_tuple.sequence as i64,
            v1_tuple.head.as_slice(),
            v1_tuple.state_root.as_slice(),
            v1_tuple.keyring_root.as_slice(),
            v1_tuple.role_allocation_root.as_slice(),
            v1_tuple.migration_digest.as_slice(),
        ],
    )
    .expect("write anchored v1 ledger");
    let _: (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(FULL)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .expect("checkpoint v1 DB");
    drop(conn);
    prepared
        .database_committed(proof)
        .expect("database_committed")
        .select_next()
        .expect("select_next")
        .compact()
        .expect("compact");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrading_anchored_v1_home_to_v2_preserves_agents_hosts_historical_carriers_and_restarts()
{
    use advance_shared_types::sensitive_observation::ObservationNode;

    for insert_legacy_cron in [false, true] {
        let workspace = tempfile::tempdir().expect("workspace");
        let trigger_root = workspace.path().join(".triggers");
        std::fs::create_dir_all(&trigger_root).unwrap();

        let initial_registry = Arc::new(
            ComponentRegistry::open_in(&trigger_root, "components.db")
                .await
                .expect("initial registry"),
        );
        let initial_runtime =
            bootstrap_contract218(workspace.path(), Arc::clone(&initial_registry))
                .await
                .expect("initial bootstrap");
        let initial_carriers = Arc::new(
            ObservationCarrierStore::open(workspace.path()).expect("initial carrier store"),
        );
        let initial_projector = Contract219EventProjector::build(
            Arc::clone(&initial_runtime.provider),
            Arc::clone(&initial_runtime.ready_issuer),
            initial_runtime.boot_id,
            Arc::clone(&initial_carriers),
        )
        .await
        .expect("initial projector");
        initial_projector
            .register_agent("root")
            .await
            .expect("register root");
        initial_projector
            .register_agent("researcher")
            .await
            .expect("register researcher");

        let mut pre_upgrade_event = Event::observability(
            "run.completed",
            "researcher",
            serde_json::json!({"summary": "pre-upgrade historical turn"}),
            None,
        );
        pre_upgrade_event.id = "pre-upgrade-event-1".to_owned();
        assert!(matches!(
            initial_projector.project(&pre_upgrade_event),
            ObservationProjection::Unchanged
        ));
        let pre_upgrade_carrier = initial_carriers
            .get("pre-upgrade-event-1")
            .expect("read carrier")
            .expect("pre-upgrade event carrier persisted");

        drop(initial_projector);
        drop(initial_carriers);
        drop(initial_runtime);
        drop(initial_registry);

        convert_stopped_home_to_anchored_v1(workspace.path(), insert_legacy_cron);
        {
            let v1_conn = rusqlite::Connection::open(trigger_root.join("components.db")).unwrap();
            let raw_count: i64 = v1_conn
                .query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                raw_count, 34,
                "anchored v1 home must have 34 raw sqlite_master objects"
            );
        }

        // Simulate upgrading Along <= 0.1.86 (v1) -> Along 0.1.89+ (v2).
        let upgraded_registry = Arc::new(
            ComponentRegistry::open_in(&trigger_root, "components.db")
                .await
                .expect("open_in must accept exact anchored v1 registry"),
        );
        let upgraded_runtime =
            bootstrap_contract218(workspace.path(), Arc::clone(&upgraded_registry))
                .await
                .expect("bootstrap_contract218 must upgrade v1 -> v2 seamlessly");

        {
            let v2_conn = rusqlite::Connection::open(trigger_root.join("components.db")).unwrap();
            let v2_non_seq_count: i64 = v2_conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE name != 'sqlite_sequence'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                v2_non_seq_count, 29,
                "upgraded DB must have exact 29-object v2 schema"
            );
            let components_exists: i64 = v2_conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='components'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                components_exists, 0,
                "legacy components table must be dropped"
            );
        }

        let upgraded_carriers = Arc::new(
            ObservationCarrierStore::open(workspace.path()).expect("upgraded carrier store"),
        );
        let upgraded_projector = Contract219EventProjector::build(
            Arc::clone(&upgraded_runtime.provider),
            Arc::clone(&upgraded_runtime.ready_issuer),
            upgraded_runtime.boot_id,
            Arc::clone(&upgraded_carriers),
        )
        .await
        .expect("upgraded projector");

        upgraded_projector
            .require_live_source("root")
            .expect("root agent preserved across v1 -> v2 upgrade");
        upgraded_projector
            .require_live_source("researcher")
            .expect("child agent preserved across v1 -> v2 upgrade");
        for host in [
            HostEmitterId::Runtime,
            HostEmitterId::RetentionSweeper,
            HostEmitterId::PackManager,
        ] {
            upgraded_projector
                .require_live_source(host.canonical_id())
                .expect("host emitter preserved across v1 -> v2 upgrade");
        }

        // Pre-upgrade historical event carrier sealed on v1 must STILL verify on v2!
        upgraded_projector
            .bind_persisted_history(
                &pre_upgrade_carrier,
                ObservationNode::Object(Vec::new()),
                ObservationNode::Object(vec![
                    (
                        "event_id".to_owned(),
                        ObservationNode::String("pre-upgrade-event-1".to_owned()),
                    ),
                    (
                        "occurred_at".to_owned(),
                        ObservationNode::String("2026-12-16T00:00:00Z".to_owned()),
                    ),
                    (
                        "kind".to_owned(),
                        ObservationNode::String("run.completed".to_owned()),
                    ),
                    (
                        "summary".to_owned(),
                        ObservationNode::String("pre-upgrade historical turn".to_owned()),
                    ),
                    (
                        "params".to_owned(),
                        ObservationNode::CanonicalCapParams(Vec::new()),
                    ),
                ]),
            )
            .expect("historical pre-upgrade v1 carrier must verify cleanly after v2 upgrade");

        let mut post_upgrade_event = Event::observability(
            "run.completed",
            "researcher",
            serde_json::json!({"summary": "post-upgrade turn"}),
            None,
        );
        post_upgrade_event.id = "post-upgrade-event-1".to_owned();
        assert!(matches!(
            upgraded_projector.project(&post_upgrade_event),
            ObservationProjection::Unchanged
        ));
        assert!(upgraded_carriers
            .get("post-upgrade-event-1")
            .unwrap()
            .is_some());

        drop(upgraded_projector);
        drop(upgraded_carriers);
        drop(upgraded_runtime);
        drop(upgraded_registry);

        // Subsequent restart on the already-upgraded v2 home must also boot cleanly.
        let second_registry = Arc::new(
            ComponentRegistry::open_in(&trigger_root, "components.db")
                .await
                .expect("second open_in on v2 home"),
        );
        let second_runtime = bootstrap_contract218(workspace.path(), second_registry)
            .await
            .expect("second restart on upgraded v2 home");
        let second_projector = Contract219EventProjector::build(
            Arc::clone(&second_runtime.provider),
            Arc::clone(&second_runtime.ready_issuer),
            second_runtime.boot_id,
            Arc::new(ObservationCarrierStore::open(workspace.path()).unwrap()),
        )
        .await
        .expect("second projector");
        second_projector
            .require_live_source("root")
            .expect("root live after second restart");
        second_projector
            .require_live_source("researcher")
            .expect("researcher live after second restart");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_row_tamper_on_anchored_v1_home_fails_closed_before_v2_upgrade() {
    let workspace = tempfile::tempdir().expect("workspace");
    let trigger_root = workspace.path().join(".triggers");
    std::fs::create_dir_all(&trigger_root).unwrap();

    let registry = Arc::new(
        ComponentRegistry::open_in(&trigger_root, "components.db")
            .await
            .expect("initial registry"),
    );
    let runtime = bootstrap_contract218(workspace.path(), Arc::clone(&registry))
        .await
        .expect("initial bootstrap");
    let projector = Contract219EventProjector::build(
        Arc::clone(&runtime.provider),
        Arc::clone(&runtime.ready_issuer),
        runtime.boot_id,
        Arc::new(ObservationCarrierStore::open(workspace.path()).unwrap()),
    )
    .await
    .expect("initial projector");
    projector.register_agent("root").await.expect("root");
    drop(projector);
    drop(runtime);
    drop(registry);

    convert_stopped_home_to_anchored_v1(workspace.path(), false);

    // Offline tamper a row in v1 SQLite without updating the anchored v1 state_root.
    {
        let conn = rusqlite::Connection::open(trigger_root.join("components.db")).unwrap();
        conn.execute(
            "UPDATE observation_identity_authority SET last_incarnation = 99 WHERE id = 'root'",
            [],
        )
        .unwrap();
    }

    let reopened = Arc::new(
        ComponentRegistry::open_in(&trigger_root, "components.db")
            .await
            .expect("schema is still v1"),
    );
    let err = match bootstrap_contract218(workspace.path(), reopened).await {
        Ok(_) => panic!("tampered v1 row must fail closed before v2 upgrade"),
        Err(error) => error,
    };
    assert!(
        err.contains("v1 state-root scan disagrees with the anchored ledger"),
        "unexpected error: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_recovers_interrupted_pending_keyring_and_roles_across_v1_upgrade_and_v2_restarts(
) {
    use advance_cli::contract218_anchor::{
        FilePlatformMonotonicAnchorStore, FilePlatformMonotonicRecord, HmacPlatformAnchorSeal,
        HmacRegistryManifestSeal,
    };
    use advance_cli::contract218_keyring::FilePersistedIdentityKeyringCustody;
    use advance_scheduler::observation_anchor::{RegistryAnchorTransaction, RegistryHeadContext};
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    let workspace = tempfile::tempdir().expect("workspace");
    let trigger_root = workspace.path().join(".triggers");
    std::fs::create_dir_all(&trigger_root).unwrap();

    // 1. Initialize home and register root + researcher.
    let registry = Arc::new(
        ComponentRegistry::open_in(&trigger_root, "components.db")
            .await
            .expect("initial registry"),
    );
    let runtime = bootstrap_contract218(workspace.path(), Arc::clone(&registry))
        .await
        .expect("initial bootstrap");
    let projector = Contract219EventProjector::build(
        Arc::clone(&runtime.provider),
        Arc::clone(&runtime.ready_issuer),
        runtime.boot_id,
        Arc::new(ObservationCarrierStore::open(workspace.path()).unwrap()),
    )
    .await
    .expect("initial projector");
    projector.register_agent("root").await.expect("root");
    projector
        .register_agent("researcher")
        .await
        .expect("researcher");
    drop(projector);
    drop(runtime);
    drop(registry);

    // 2. Downgrade to anchored v1 AND leave `contract218.keyring.pending` on disk
    //    (exact reproduction of iOS background SIGKILL during event carrier sealing
    //    followed by upgrading to v0.1.95 / Along 0.1.90).
    convert_stopped_home_to_anchored_v1(workspace.path(), false);

    let canonical_workspace = std::fs::canonicalize(workspace.path()).unwrap();
    let canonical_triggers = std::fs::canonicalize(&trigger_root).unwrap();
    let workspace_key = hex::encode(Sha256::digest(
        canonical_workspace.to_string_lossy().as_bytes(),
    ));
    let platform = std::env::temp_dir()
        .join("advance-agents-contract218-platform")
        .join(workspace_key);
    let head_context = {
        let conn = rusqlite::Connection::open(canonical_triggers.join("components.db")).unwrap();
        let (marker_vec, epoch): (Vec<u8>, i64) = conn
            .query_row(
                "SELECT current_marker_root,current_manifest_key_epoch
                 FROM observation_registry_head_context WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        RegistryHeadContext::unchanged(marker_vec.try_into().unwrap(), epoch as u32).unwrap()
    };

    {
        let master_vec = std::fs::read(platform.join("contract218.host-master")).unwrap();
        let master = Zeroizing::new(<[u8; 32]>::try_from(master_vec.as_slice()).unwrap());
        let record = Arc::new(
            FilePlatformMonotonicRecord::open(platform.join("contract218.platform-record"))
                .unwrap(),
        );
        let selector =
            Arc::new(HmacPlatformAnchorSeal::consume_platform_key(1, master.clone()).unwrap());
        let manifest = Arc::new(
            HmacRegistryManifestSeal::consume_host_master_keys(vec![(1, master.clone())]).unwrap(),
        );
        let anchor = FilePlatformMonotonicAnchorStore::acquire(
            &platform,
            &canonical_triggers,
            record,
            selector,
            manifest,
        )
        .unwrap();
        let keyring =
            FilePersistedIdentityKeyringCustody::from_anchor_store(&anchor, vec![(1, master)])
                .unwrap();
        let _uncommitted_pending = keyring
            .prepare_last_issued_replacement(1, 1_900_000_000_000, head_context.clone())
            .expect("write contract218.keyring.pending before simulated iOS SIGKILL");
        assert!(platform.join("contract218.keyring.pending").is_file());
    }

    // Boot must roll back `contract218.keyring.pending` AND upgrade v1 -> v2 seamlessly!
    let upgraded_registry = Arc::new(
        ComponentRegistry::open_in(&trigger_root, "components.db")
            .await
            .expect("open v1 registry"),
    );
    let upgraded_runtime = bootstrap_contract218(workspace.path(), Arc::clone(&upgraded_registry))
        .await
        .expect("bootstrap must reconcile pending keyring and upgrade v1 -> v2");
    assert!(!platform.join("contract218.keyring.pending").exists());
    let upgraded_projector = Contract219EventProjector::build(
        Arc::clone(&upgraded_runtime.provider),
        Arc::clone(&upgraded_runtime.ready_issuer),
        upgraded_runtime.boot_id,
        Arc::new(ObservationCarrierStore::open(workspace.path()).unwrap()),
    )
    .await
    .expect("upgraded projector");
    upgraded_projector.require_live_source("root").unwrap();
    upgraded_projector
        .require_live_source("researcher")
        .unwrap();
    drop(upgraded_projector);
    drop(upgraded_runtime);
    drop(upgraded_registry);

    // 3. Simulate iOS SIGKILL AFTER SQLite committed keyring rotation + anchor entered
    //    `PendingCurrent` (before `select_next`/`compact` and before `keyring.pending` rename),
    //    plus a torn `.contract218.roles.pending.tmp`.
    {
        let master_vec = std::fs::read(platform.join("contract218.host-master")).unwrap();
        let master = Zeroizing::new(<[u8; 32]>::try_from(master_vec.as_slice()).unwrap());
        let record = Arc::new(
            FilePlatformMonotonicRecord::open(platform.join("contract218.platform-record"))
                .unwrap(),
        );
        let selector =
            Arc::new(HmacPlatformAnchorSeal::consume_platform_key(1, master.clone()).unwrap());
        let manifest = Arc::new(
            HmacRegistryManifestSeal::consume_host_master_keys(vec![(1, master.clone())]).unwrap(),
        );
        let anchor = FilePlatformMonotonicAnchorStore::acquire(
            &platform,
            &canonical_triggers,
            record,
            selector,
            manifest,
        )
        .unwrap();
        let keyring =
            FilePersistedIdentityKeyringCustody::from_anchor_store(&anchor, vec![(1, master)])
                .unwrap();
        let mut rotated = keyring
            .prepare_rotate(1, head_context)
            .expect("write rotated contract218.keyring.pending");
        let next_tuple = rotated.anchor_next().clone();
        let prep = rotated.take_anchor_preparation().unwrap();
        let _proof = prep.database_commit_proof_for_test(&anchor).unwrap();
        let _prepared_anchor = prep.prepare_external_anchor(&anchor).unwrap();

        let conn = rusqlite::Connection::open(canonical_triggers.join("components.db")).unwrap();
        conn.execute(
            "UPDATE observation_persisted_keyring_entries SET status='verify-only' WHERE key_id=1",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO observation_persisted_keyring_entries
                (key_id,status,master_key_epoch,last_issued_at_ms)
             VALUES (2,'signing',1,0)",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE observation_identity_ledger
             SET committed_sequence=?1, committed_head_digest=?2, committed_keyring_root=?3
             WHERE singleton=1",
            rusqlite::params![
                next_tuple.sequence as i64,
                next_tuple.head.as_slice(),
                next_tuple.keyring_root.as_slice(),
            ],
        )
        .unwrap();
        let _: (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(FULL)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        std::fs::write(
            platform.join(".contract218.roles.pending.tmp"),
            b"torn-ios-role-temp",
        )
        .unwrap();
        // Drop `_prepared_anchor` and `rotated` without calling `select_next`, `compact`,
        // or `commit_anchored`: anchor is left in `PendingCurrent` AND `contract218.keyring.pending`
        // (with signing_key_id = 2) is unpromoted!
        assert!(matches!(
            anchor.observe().unwrap(),
            advance_scheduler::observation_anchor::RegistryAnchorWorld::PendingCurrent { .. }
        ));
    }

    let recovered_registry = Arc::new(
        ComponentRegistry::open_in(&trigger_root, "components.db")
            .await
            .expect("open registry with PendingCurrent anchor + pending rotated keyring"),
    );
    let recovered_runtime =
        bootstrap_contract218(workspace.path(), Arc::clone(&recovered_registry))
            .await
            .expect("bootstrap must promote PendingCurrent anchor + pending keyring (key_id=2) + clean torn role temp");
    assert!(!platform.join("contract218.keyring.pending").exists());
    assert!(!platform.join(".contract218.roles.pending.tmp").exists());
    let recovered_projector = Contract219EventProjector::build(
        Arc::clone(&recovered_runtime.provider),
        Arc::clone(&recovered_runtime.ready_issuer),
        recovered_runtime.boot_id,
        Arc::new(ObservationCarrierStore::open(workspace.path()).unwrap()),
    )
    .await
    .expect("recovered projector on signing_key_id = 2");
    recovered_projector.require_live_source("root").unwrap();
    recovered_projector
        .require_live_source("researcher")
        .unwrap();
}
