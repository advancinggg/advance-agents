//! AC-01 WIT integration tests — the 5 `agent-memory` host functions are
//! registered + dispatchable + round-trip via the `HostFunctionHandler`
//! interface.
//!
//! The tests construct a real `InMemoryHostRegistry`, register the 5 host fns
//! via `register_agent_memory`, then call each registered handler directly
//! (using a synthesized `HostCallContext`) to verify dispatch correctness +
//! `Val` encoding shape.

use std::sync::Arc;

use advance_runtime::host_registry::{HostCallContext, HostRegistry, InMemoryHostRegistry};
use cap_memory::{
    register_agent_memory, L6CursorStore, MemoryStore, NoopEventBus, CAPABILITY, NAMESPACE,
};
use wasmtime::component::Val;

fn ctx_for(agent: &str) -> HostCallContext {
    HostCallContext {
        agent_id: agent.to_string(),
        trace_id: "trace-1".to_string(),
        turn_id: None,
        transcript_scope: None,
        capability: CAPABILITY.to_string(),
        function: format!("{}::test", NAMESPACE),
        run_id: None,
        iteration: None,
    }
}

fn registry_with_store() -> (Arc<InMemoryHostRegistry>, Arc<MemoryStore>) {
    let reg = Arc::new(InMemoryHostRegistry::new());
    let store = Arc::new(MemoryStore::new());
    // Slice G: 4-arg signature (cursor_store added). NoopEventBus +
    // fresh L6CursorStore keep these AC-01 round-trip tests behaviourally
    // identical to slice B/D (OBS-09 regression lock); `memory.*` emission
    // is asserted separately in integration_observability; cursor-reset
    // side effect is asserted separately in integration_slice_g.
    register_agent_memory(
        reg.as_ref(),
        Arc::clone(&store),
        Arc::new(NoopEventBus),
        Arc::new(L6CursorStore::new()),
    );
    (reg, store)
}

fn spec_named<'a>(
    specs: &'a [advance_runtime::host_registry::HostFunctionSpec],
    name: &str,
) -> &'a advance_runtime::host_registry::HostFunctionSpec {
    specs
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("no spec named {}", name))
}

#[test]
fn agent_memory_wit_registers_under_capability_memory() {
    let (reg, _store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    assert_eq!(specs.len(), 6, "6 host fns registered");
    for s in &specs {
        assert_eq!(s.capability, CAPABILITY);
        assert_eq!(s.namespace, NAMESPACE);
    }
    let names: std::collections::HashSet<_> = specs.iter().map(|s| s.name.clone()).collect();
    for n in [
        "remember",
        "recall",
        "forget",
        "recall-at",
        "rollback-memory",
        "complete-task",
    ] {
        assert!(names.contains(n), "missing {}", n);
    }
}

/// PRD §11.1.2: `remember()` writes the entry as outside a task (`task_origin` null, the
/// `_manual` source at turn 0), and notes its id, so that the turn's end traces it to the
/// turn when the turn ran in a task.
#[tokio::test]
async fn remember_writes_the_manual_source_and_notes_the_entry() {
    let (reg, store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let remember = spec_named(&specs, "remember");
    let r = remember
        .handler
        .call(
            ctx_for("a"),
            vec![
                Val::String("the build runs nightly".into()),
                Val::List(vec![]),
            ],
            1,
        )
        .await
        .expect("remember dispatch ok");
    let id = match &r[0] {
        Val::Result(Ok(Some(payload))) => match payload.as_ref() {
            Val::String(id) => id.clone(),
            other => panic!("expected the entry's id, got {other:?}"),
        },
        other => panic!("expected Val::Result(Ok(Some(String))), got {other:?}"),
    };
    let entry = store.get("a", &id).expect("the entry");
    assert_eq!(entry.task_origin, None);
    assert_eq!(entry.sources, vec![cap_memory::MemorySource::manual()]);
    assert_eq!(store.take_remembered("a"), vec![id]);
    assert!(store.take_remembered("a").is_empty(), "taken once");
}

#[tokio::test]
async fn remember_then_recall_round_trip() {
    let (reg, _store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let remember = spec_named(&specs, "remember");
    let recall = spec_named(&specs, "recall");

    // remember("hello world", ["tag-a", "tag-b"])
    let r = remember
        .handler
        .call(
            ctx_for("agent:a"),
            vec![
                Val::String("hello world".into()),
                Val::List(vec![
                    Val::String("tag-a".into()),
                    Val::String("tag-b".into()),
                ]),
            ],
            1,
        )
        .await
        .expect("remember dispatch ok");
    assert_eq!(r.len(), 1);
    match &r[0] {
        Val::Result(Ok(Some(payload))) => {
            assert!(matches!(payload.as_ref(), Val::String(_)));
        }
        other => panic!("expected Val::Result(Ok(Some(String))), got {:?}", other),
    }

    // recall("hello", 10) → list of length 1
    let r = recall
        .handler
        .call(
            ctx_for("agent:a"),
            vec![Val::String("hello".into()), Val::U32(10)],
            1,
        )
        .await
        .expect("recall dispatch ok");
    match &r[0] {
        Val::Result(Ok(Some(payload))) => match payload.as_ref() {
            Val::List(items) => assert_eq!(items.len(), 1, "1 hit"),
            other => panic!("expected Val::List, got {:?}", other),
        },
        other => panic!("expected Val::Result(Ok(Some(List))), got {:?}", other),
    }
}

#[tokio::test]
async fn forget_excludes_from_subsequent_recall_and_lowers_to_unit_ok() {
    let (reg, _store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let remember = spec_named(&specs, "remember");
    let forget = spec_named(&specs, "forget");
    let recall = spec_named(&specs, "recall");

    // Insert via remember.
    let r = remember
        .handler
        .call(
            ctx_for("agent:a"),
            vec![Val::String("the secret".into()), Val::List(vec![])],
            1,
        )
        .await
        .expect("remember ok");
    let id = match &r[0] {
        Val::Result(Ok(Some(payload))) => match payload.as_ref() {
            Val::String(s) => s.clone(),
            other => panic!("expected String id, got {:?}", other),
        },
        other => panic!("expected Ok(Some(String)), got {:?}", other),
    };

    // forget(id) — unit OK arm: Val::Result(Ok(None)).
    let r = forget
        .handler
        .call(ctx_for("agent:a"), vec![Val::String(id.clone())], 1)
        .await
        .expect("forget ok");
    match &r[0] {
        Val::Result(Ok(None)) => {}
        other => panic!(
            "forget MUST lower to Val::Result(Ok(None)) for the unit-OK arm; got {:?}",
            other
        ),
    }

    // recall: the forgotten entry is excluded.
    let r = recall
        .handler
        .call(
            ctx_for("agent:a"),
            vec![Val::String("secret".into()), Val::U32(10)],
            1,
        )
        .await
        .expect("recall ok");
    match &r[0] {
        Val::Result(Ok(Some(payload))) => match payload.as_ref() {
            Val::List(items) => assert_eq!(items.len(), 0, "forgotten entry excluded"),
            other => panic!("expected Val::List, got {:?}", other),
        },
        other => panic!("expected Ok(Some(List)), got {:?}", other),
    }
}

#[tokio::test]
async fn recall_at_filters_by_created_at_in_process() {
    let (reg, store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let recall_at = spec_named(&specs, "recall-at");

    // Insert two entries directly into the store with different timestamps.
    // (The `remember` host fn now derives `created_at` from its injected
    // `Clock` — slice m011-memory-persist AC-42 — but this temporal-filter
    // test wants two explicit, controlled timestamps, so it inserts via the
    // store directly rather than through `remember`.)
    use cap_memory::{MemoryEntry, MemoryStatus, MemoryType};
    let early = MemoryEntry {
        id: "early".into(),
        agent_id: "agent:a".into(),
        entry_type: MemoryType::Fact,
        content: "early note".into(),
        tags: vec![],
        created_at: "2026-01-01T00:00:00Z".into(),
        task_origin: None,
        is_active: true,
        superseded_by: None,
        status: MemoryStatus::Active,
        supersession_reason: None,
        cluster_id: None,
        sources: vec![],
    };
    let late = MemoryEntry {
        id: "late".into(),
        agent_id: "agent:a".into(),
        entry_type: MemoryType::Fact,
        content: "late note".into(),
        tags: vec![],
        created_at: "2026-06-01T00:00:00Z".into(),
        task_origin: None,
        is_active: true,
        superseded_by: None,
        status: MemoryStatus::Active,
        supersession_reason: None,
        cluster_id: None,
        sources: vec![],
    };
    store.insert("agent:a", early).expect("early ok");
    store.insert("agent:a", late).expect("late ok");

    let r = recall_at
        .handler
        .call(
            ctx_for("agent:a"),
            vec![
                Val::String("note".into()),
                Val::String("2026-03-01T00:00:00Z".into()),
                Val::U32(10),
            ],
            1,
        )
        .await
        .expect("recall-at ok");
    match &r[0] {
        Val::Result(Ok(Some(payload))) => match payload.as_ref() {
            Val::List(items) => {
                assert_eq!(items.len(), 1, "only the early entry passes the cutoff")
            }
            other => panic!("expected Val::List, got {:?}", other),
        },
        other => panic!("expected Ok(Some(List)), got {:?}", other),
    }
}

#[tokio::test]
async fn rollback_memory_drops_entries_after_timestamp_in_process() {
    let (reg, store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let rollback = spec_named(&specs, "rollback-memory");

    use cap_memory::{MemoryEntry, MemoryStatus, MemoryType};
    for (id, ts) in [
        ("early", "2026-01-01T00:00:00Z"),
        ("late", "2026-06-01T00:00:00Z"),
    ] {
        let e = MemoryEntry {
            id: id.into(),
            agent_id: "agent:a".into(),
            entry_type: MemoryType::Fact,
            content: id.into(),
            tags: vec![],
            created_at: ts.into(),
            task_origin: None,
            is_active: true,
            superseded_by: None,
            status: MemoryStatus::Active,
            supersession_reason: None,
            cluster_id: None,
            sources: vec![],
        };
        store.insert("agent:a", e).expect("insert ok");
    }

    let r = rollback
        .handler
        .call(
            ctx_for("agent:a"),
            vec![Val::String("2026-03-01T00:00:00Z".into())],
            1,
        )
        .await
        .expect("rollback-memory ok");
    match &r[0] {
        Val::Result(Ok(None)) => {}
        other => panic!(
            "rollback-memory MUST lower to Val::Result(Ok(None)) for the unit-OK arm; got {:?}",
            other
        ),
    }
    let surviving = store.list("agent:a");
    assert_eq!(surviving.len(), 1);
    assert_eq!(surviving[0].id, "early");
}

#[tokio::test]
async fn wit_error_lowering_path_returns_variant() {
    let (reg, _store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let forget = spec_named(&specs, "forget");

    // forget("nonexistent-id") — store returns Invalid("entry id ... not found"),
    // which the handler maps to WitMemoryError::NotFound for the WIT surface.
    let r = forget
        .handler
        .call(
            ctx_for("agent:a"),
            vec![Val::String("does-not-exist".into())],
            1,
        )
        .await
        .expect("forget dispatch ok");
    match &r[0] {
        Val::Result(Err(Some(payload))) => match payload.as_ref() {
            Val::Variant(name, Some(inner)) => {
                assert_eq!(name, "not-found");
                assert!(matches!(inner.as_ref(), Val::String(_)));
            }
            other => panic!("expected Variant(not-found, Some(String)), got {:?}", other),
        },
        other => panic!("expected Err(Some(Variant)), got {:?}", other),
    }
}

// ─────────────────────────────────────────────────────────────────────
// Round-13 adversarial-fix coverage: DoS caps + timestamp validation
// ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn remember_rejects_oversized_content() {
    use cap_memory::wit_impl::MAX_CONTENT_BYTES;
    let (reg, _store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let remember = spec_named(&specs, "remember");
    let huge = "A".repeat(MAX_CONTENT_BYTES + 1);
    let r = remember
        .handler
        .call(
            ctx_for("agent:a"),
            vec![Val::String(huge), Val::List(vec![])],
            1,
        )
        .await
        .expect("dispatch ok");
    match &r[0] {
        Val::Result(Err(Some(payload))) => match payload.as_ref() {
            Val::Variant(name, _) => assert_eq!(name, "limit-exceeded"),
            other => panic!("expected limit-exceeded Variant, got {:?}", other),
        },
        other => panic!("expected Err(Some(...)), got {:?}", other),
    }
}

#[tokio::test]
async fn remember_rejects_too_many_tags() {
    use cap_memory::wit_impl::MAX_TAGS_COUNT;
    let (reg, _store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let remember = spec_named(&specs, "remember");
    let tags: Vec<Val> = (0..MAX_TAGS_COUNT + 1)
        .map(|i| Val::String(format!("t{}", i)))
        .collect();
    let r = remember
        .handler
        .call(
            ctx_for("agent:a"),
            vec![Val::String("ok".into()), Val::List(tags)],
            1,
        )
        .await
        .expect("dispatch ok");
    match &r[0] {
        Val::Result(Err(Some(payload))) => match payload.as_ref() {
            Val::Variant(name, _) => assert_eq!(name, "limit-exceeded"),
            other => panic!("expected limit-exceeded Variant, got {:?}", other),
        },
        other => panic!("expected Err(Some(...)), got {:?}", other),
    }
}

#[tokio::test]
async fn recall_rejects_oversized_query() {
    use cap_memory::wit_impl::MAX_QUERY_BYTES;
    let (reg, _store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let recall = spec_named(&specs, "recall");
    let huge = "q".repeat(MAX_QUERY_BYTES + 1);
    let r = recall
        .handler
        .call(ctx_for("agent:a"), vec![Val::String(huge), Val::U32(10)], 1)
        .await
        .expect("dispatch ok");
    match &r[0] {
        Val::Result(Err(Some(payload))) => match payload.as_ref() {
            Val::Variant(name, _) => assert_eq!(name, "limit-exceeded"),
            other => panic!("expected limit-exceeded Variant, got {:?}", other),
        },
        other => panic!("expected Err(Some(...)), got {:?}", other),
    }
}

#[tokio::test]
async fn rollback_memory_rejects_malformed_timestamp() {
    let (reg, _store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let rollback = spec_named(&specs, "rollback-memory");

    for bad_ts in [
        "9",              // too short
        "9999-12-31T",    // valid shape but too short — actually len 11 = boundary
        "junk-string-zz", // doesn't match YYYY-MM-DDT
        "",               // empty
        "Z",              // single char
    ] {
        let r = rollback
            .handler
            .call(ctx_for("agent:a"), vec![Val::String(bad_ts.into())], 1)
            .await
            .expect("dispatch ok");
        match &r[0] {
            Val::Result(Err(Some(payload))) => match payload.as_ref() {
                Val::Variant(name, _) => assert_eq!(
                    name, "storage-error",
                    "malformed ts {:?} should lower to storage-error",
                    bad_ts
                ),
                other => panic!("unexpected payload shape: {:?}", other),
            },
            // Edge: "9999-12-31T" has len 11 which is the lower bound of the
            // validator. The shape prefix matches (YYYY-MM-DDT), so the
            // validator accepts it and the store rollback runs successfully
            // (just nothing to retain that's <= "9999-12-31T", but bucket is
            // empty here so Ok(None)).
            Val::Result(Ok(None)) if bad_ts == "9999-12-31T" => {}
            other => panic!("unexpected result for ts {:?}: {:?}", bad_ts, other),
        }
    }
}

#[tokio::test]
async fn recall_with_limit_zero_caps_to_max_recall_limit() {
    use cap_memory::wit_impl::MAX_RECALL_LIMIT;
    let (reg, store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let recall = spec_named(&specs, "recall");

    // Seed MAX_RECALL_LIMIT + 50 entries.
    use cap_memory::{MemoryEntry, MemoryStatus, MemoryType};
    let total = MAX_RECALL_LIMIT as usize + 50;
    for i in 0..total {
        let e = MemoryEntry {
            id: format!("e{}", i),
            agent_id: "agent:a".into(),
            entry_type: MemoryType::Fact,
            content: format!("hit {}", i),
            tags: vec![],
            created_at: "2026-01-01T00:00:00Z".into(),
            task_origin: None,
            is_active: true,
            superseded_by: None,
            status: MemoryStatus::Active,
            supersession_reason: None,
            cluster_id: None,
            sources: vec![],
        };
        store.insert("agent:a", e).expect("insert ok");
    }
    let r = recall
        .handler
        .call(
            ctx_for("agent:a"),
            vec![Val::String("hit".into()), Val::U32(0)], // limit=0 → capped
            1,
        )
        .await
        .expect("recall ok");
    match &r[0] {
        Val::Result(Ok(Some(payload))) => match payload.as_ref() {
            Val::List(items) => assert_eq!(
                items.len(),
                MAX_RECALL_LIMIT as usize,
                "limit=0 must cap to MAX_RECALL_LIMIT, not return all {}",
                total
            ),
            other => panic!("expected Val::List, got {:?}", other),
        },
        other => panic!("expected Ok(Some(List)), got {:?}", other),
    }
}

/// What a guest's `recall` returns for `agent` and `query`: the ids of the entries.
async fn recalled_ids(
    recall: &advance_runtime::host_registry::HostFunctionSpec,
    agent: &str,
    query: &str,
) -> Vec<String> {
    let r = recall
        .handler
        .call(
            ctx_for(agent),
            vec![Val::String(query.into()), Val::U32(10)],
            1,
        )
        .await
        .expect("recall ok");
    let Val::Result(Ok(Some(payload))) = &r[0] else {
        panic!("expected Ok(Some(List)), got {:?}", r[0]);
    };
    let Val::List(items) = payload.as_ref() else {
        panic!("expected Val::List, got {payload:?}");
    };
    items
        .iter()
        .map(|item| {
            let Val::Record(fields) = item else {
                panic!("expected a memory-entry record, got {item:?}");
            };
            match fields.iter().find(|(name, _)| name == "id") {
                Some((_, Val::String(id))) => id.clone(),
                other => panic!("expected the entry's id, got {other:?}"),
            }
        })
        .collect()
}

/// The entries a terminated agent hands over to its heir ([`MemoryStore::hand_over`]) are
/// the heir's to recall through the guest's own `recall`, as its own are, and no longer the
/// terminated agent's. A guest cannot write the tag that names where an entry came from, in
/// a look-alike spelling either.
#[tokio::test]
async fn recall_finds_the_entries_handed_over_to_the_agent() {
    let (reg, store) = registry_with_store();
    let specs = reg.lookup(CAPABILITY);
    let remember = spec_named(&specs, "remember");
    let recall = spec_named(&specs, "recall");
    let r = remember
        .handler
        .call(
            ctx_for("kid"),
            vec![
                Val::String("the staging password rotates on fridays".into()),
                Val::List(vec![]),
            ],
            1,
        )
        .await
        .expect("remember ok");
    let Val::Result(Ok(Some(payload))) = &r[0] else {
        panic!("expected Ok(Some(String)), got {:?}", r[0]);
    };
    let Val::String(id) = payload.as_ref() else {
        panic!("expected the entry's id, got {payload:?}");
    };
    assert_eq!(recalled_ids(recall, "kid", "staging").await, [id.clone()]);

    store.hand_over("kid", "root").expect("hand over");
    assert_eq!(
        recalled_ids(recall, "root", "staging").await,
        [id.clone()],
        "the heir recalls it"
    );
    assert!(recalled_ids(recall, "kid", "staging").await.is_empty());

    let r = remember
        .handler
        .call(
            ctx_for("kid"),
            vec![
                Val::String("mine".into()),
                Val::List(vec![Val::String("From-Agent:root".into())]),
            ],
            1,
        )
        .await
        .expect("remember dispatch ok");
    assert!(
        matches!(&r[0], Val::Result(Err(_))),
        "a look-alike provenance tag is refused: {:?}",
        r[0]
    );
}

#[tokio::test]
async fn complete_task_marks_summary_emits_event_reopens_and_triggers_l6_condition_3() {
    use advance_shared_types::event::Event;
    use advance_shared_types::mailbox::{ActionResult, Message, MessageContext, MessageKind};
    use advance_shared_types::traits::{EventBusEmit, PostProcessorHook};
    use std::sync::{Arc, Mutex};
    use std::time::SystemTime;

    struct CaptureBus(Mutex<Vec<Event>>);
    impl EventBusEmit for CaptureBus {
        fn emit(&self, event: Event) {
            self.0.lock().unwrap().push(event);
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let tasks_root = tmp.path().join("tasks");
    let mem_root = tmp.path().join("mem");
    let bus = Arc::new(CaptureBus(Mutex::new(Vec::new())));
    let bus_ss: Arc<dyn EventBusEmit + Send + Sync> = bus.clone();
    let reg = InMemoryHostRegistry::new();
    let store = Arc::new(MemoryStore::new());
    let cursors = Arc::new(L6CursorStore::with_root(mem_root));
    register_agent_memory(&reg, store.clone(), bus_ss.clone(), cursors.clone());
    let specs = reg.lookup(CAPABILITY);
    let complete = spec_named(&specs, "complete-task");

    let mut comp = cap_memory::Components::wired(
        Arc::new(cap_memory::StubBatchExtractor::with_extraction(
            Default::default(),
        )),
        cap_memory::Reconciler::from_concrete(
            Arc::new(cap_memory::InMemorySimilarityIndex::new()),
            cap_memory::DEFAULT_THRESHOLD,
        ),
        store,
        Arc::new(cap_memory::FailureCooldown::new(600)),
        Arc::new(cap_memory::SystemClock),
        bus_ss,
    )
    .with_tasks_root(&tasks_root)
    .with_write_agent_id("a");
    comp.cursor_store = cursors.clone();
    let sqlite = comp.sqlite_index();
    let pp = cap_memory::PostProcessor::with_components(comp);

    let msg_in = |task: Option<&str>| Message {
        id: "m".into(),
        kind: MessageKind::User,
        from: "user:u".into(),
        to: "agent:a".into(),
        payload: b"hello".to_vec(),
        context: task.map(|t| MessageContext {
            task_id: Some(t.into()),
            run_id: None,
            execution_id: None,
            trace_id: None,
            in_reply_to: None,
            correlation_id: None,
        }),
        timestamp: SystemTime::now(),
        origin: None,
    };
    let empty_res = ActionResult {
        new_state: vec![],
        actions: vec![],
    };

    // Unknown / unsafe / default / auto task ids are refused at call time with not-found.
    for bad in ["unknown", "../escape", ".hidden", "_agent-a", "auto:a"] {
        let out = complete
            .handler
            .call(
                ctx_for("a"),
                vec![Val::Option(Some(Box::new(Val::String(bad.into()))))],
                1,
            )
            .await
            .unwrap();
        assert!(
            matches!(&out[0], Val::Result(Err(_))),
            "expected refusal for {bad}: {out:?}"
        );
    }

    // Param-less call in default partition produces no event and no count.
    complete
        .handler
        .call(ctx_for("a"), vec![Val::Option(None)], 1)
        .await
        .unwrap();
    pp.run("a", &msg_in(None), &empty_res).await.unwrap();
    assert_eq!(cursors.completed_task_count("a"), 0);

    // Complete task-1 via param-less call; repeating it is a no-op; a later turn re-opens it;
    // completing task-1 again + task-2 (= 3 completions since initial cursor) fires L6 condition 3!
    complete
        .handler
        .call(ctx_for("a"), vec![Val::Option(None)], 1)
        .await
        .unwrap();
    pp.run("a", &msg_in(Some("task-1")), &empty_res)
        .await
        .unwrap();
    assert_eq!(cursors.completed_task_count("a"), 1);
    assert_eq!(sqlite.get_task("a", "task-1").unwrap().status, "completed");

    // Repeat completion on already-completed task-1: no extra count, no extra task.completed.
    complete
        .handler
        .call(
            ctx_for("a"),
            vec![Val::Option(Some(Box::new(Val::String("task-1".into()))))],
            1,
        )
        .await
        .unwrap();
    pp.run("a", &msg_in(None), &empty_res).await.unwrap();
    assert_eq!(cursors.completed_task_count("a"), 1);

    // Another agent cannot complete `a`'s task.
    let other_out = complete
        .handler
        .call(
            ctx_for("b"),
            vec![Val::Option(Some(Box::new(Val::String("task-1".into()))))],
            1,
        )
        .await
        .unwrap();
    assert!(matches!(&other_out[0], Val::Result(Err(_))));

    // Turn routed back into task-1 without complete-task re-opens it to active.
    pp.run("a", &msg_in(Some("task-1")), &empty_res)
        .await
        .unwrap();
    assert_eq!(sqlite.get_task("a", "task-1").unwrap().status, "active");
    assert_eq!(cursors.completed_task_count("a"), 1);

    // Complete reopened task-1 (= 2) and then task-2 (= 3) -> L6 consolidation_due fires!
    complete
        .handler
        .call(ctx_for("a"), vec![Val::Option(None)], 1)
        .await
        .unwrap();
    pp.run("a", &msg_in(Some("task-1")), &empty_res)
        .await
        .unwrap();
    assert_eq!(cursors.completed_task_count("a"), 2);
    assert!(
        !bus.0
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.event_type == "memory.l6_consolidation_due"),
        "2 completions since cursor start must not fire L6"
    );

    complete
        .handler
        .call(ctx_for("a"), vec![Val::Option(None)], 1)
        .await
        .unwrap();
    pp.run("a", &msg_in(Some("task-2")), &empty_res)
        .await
        .unwrap();
    assert_eq!(cursors.completed_task_count("a"), 3);
    let events = bus.0.lock().unwrap();
    let completed_evs: Vec<_> = events
        .iter()
        .filter(|e| e.event_type == "task.completed")
        .collect();
    assert_eq!(completed_evs.len(), 3);
    assert_eq!(completed_evs[0].payload["task_id"], "task-1");
    assert_eq!(completed_evs[0].payload["total_turns"], 1);
    assert_eq!(completed_evs[1].payload["task_id"], "task-1");
    assert_eq!(completed_evs[1].payload["total_turns"], 3);
    assert_eq!(completed_evs[2].payload["task_id"], "task-2");
    assert!(
        events
            .iter()
            .any(|e| e.event_type == "memory.l6_consolidation_due"),
        "3rd completion must trigger L6 consolidation_due"
    );
}
