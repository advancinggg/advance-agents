//! Unified single-track `.meta.yaml` ↔ `.md` frontmatter ↔ `EntityIndex` verification.
//!
//! Eliminates the dual-track split between progressive-loading directory `.meta.yaml` sidecars
//! and structured Markdown frontmatter / `SqliteEntityIndex`:
//! 1. `content_extract` skips `--- ... ---` YAML frontmatter (never extracting `"---"`).
//! 2. Every file (`.md` without frontmatter, `.md` with frontmatter, and non-`.md` assets)
//!    receives a stable `id: e-<ULID>` plus `name`, `slug`, `description`, `type`, `tags`,
//!    `lifecycle` in `.meta.yaml` AND projects into `EntityIndex`.
//! 3. Adding `---` frontmatter to an already-tracked plain `.md` file preserves its existing
//!    `.meta.yaml` `id` instead of minting a second ID.
//! 4. Frontmatter edits (`type`, `title`, `description`, `tags`, `lifecycle`) synchronize
//!    into `.meta.yaml`, and `fs.update-entry-meta` synchronizes back into frontmatter and
//!    notifies the `RecordObserver` across both `.md` and non-`.md` files.

mod common;

use std::sync::{Arc, Mutex};

use advance_runtime::host_registry::{HostCallContext, HostFunctionHandler};
use advance_shared_types::entity::EntityProjector;
use advance_shared_types::traits::EventBusEmit;
use cap_fs::{
    parse_frontmatter, project_entry_with_meta, DefaultAtomicWriter, DefaultVirtualPathResolver,
    FsUpdateEntryMetaHandler, FsWriteHandler, MetaMaintainer, MetaSchemaLoader, RecordObserver,
    SchemaEntityProjector, DEFAULT_FS_CONCURRENCY,
};
use chrono::Utc;
use tokio::sync::Semaphore;
use wasmtime::component::Val;

use common::{single_agent_tree, TestEmitter};

fn ctx_for(agent_id: &str) -> HostCallContext {
    HostCallContext {
        agent_id: agent_id.into(),
        trace_id: "tr-unified".into(),
        turn_id: None,
        transcript_scope: None,
        capability: "fs".into(),
        function: "advance:runtime/agent-fs::test".into(),
        run_id: None,
        iteration: None,
    }
}

struct RecordingObserver {
    hits: Mutex<Vec<(String, String)>>,
}

#[async_trait::async_trait]
impl RecordObserver for RecordingObserver {
    async fn record_file_changed(&self, agent_id: &str, path: &str) {
        self.hits
            .lock()
            .unwrap()
            .push((agent_id.to_string(), path.to_string()));
    }
}

#[tokio::test]
async fn frontmatter_content_extract_skips_yaml_delimiters() {
    let tmp = tempfile::TempDir::new().unwrap();
    let loader = Arc::new(MetaSchemaLoader::new_with_default(
        tmp.path().join("schema.yaml"),
    ));
    let mm = MetaMaintainer::new(Arc::clone(&loader), Arc::new(DefaultAtomicWriter));

    // Case 1: Frontmatter + Markdown heading body -> extracts heading, never "---".
    let (meta1, _) = mm
        .add_entry_for_write(
            None,
            "plan.md",
            b"---\ntype: project\ntitle: Launch Plan\n---\n# Real Heading Summary\n\nDetails.\n",
        )
        .unwrap();
    let e1 = meta1.entries.get("plan.md").unwrap();
    assert_eq!(e1.description, "Real Heading Summary");
    assert_eq!(e1.name, "Launch Plan");
    assert_eq!(e1.r#type, "project");
    assert!(e1.id.as_deref().unwrap_or_default().starts_with("e-"));

    // Case 2: Container frontmatter with empty body (e.g. agenda.md) -> falls back to title.
    let (meta2, _) = mm
        .add_entry_for_write(
            None,
            "agenda.md",
            b"---\nid: e-agenda01\ntitle: Team Agenda\nitems: []\n---\n",
        )
        .unwrap();
    let e2 = meta2.entries.get("agenda.md").unwrap();
    assert_eq!(e2.id.as_deref(), Some("e-agenda01"));
    assert_eq!(e2.description, "Team Agenda");
    assert_ne!(e2.description, "---");

    // Case 3: Explicit frontmatter description takes precedence.
    let (meta3, _) = mm
        .add_entry_for_write(
            None,
            "spec.md",
            b"---\ndescription: Explicit progressive summary\ntags:\n  - arch\n  - v2\n---\n# Body\n",
        )
        .unwrap();
    let e3 = meta3.entries.get("spec.md").unwrap();
    assert_eq!(e3.description, "Explicit progressive summary");
    assert_eq!(e3.tags, vec!["arch".to_string(), "v2".to_string()]);
}

#[tokio::test]
async fn plain_md_frontmatter_md_and_binary_asset_share_single_track_projection_and_id() {
    let tmp = tempfile::TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(ws.join(".agent")).unwrap();

    let loader = Arc::new(MetaSchemaLoader::new_with_default(
        ws.join(".agent/meta-schema.yaml"),
    ));
    let writer = Arc::new(DefaultAtomicWriter);
    let maintainer = Arc::new(MetaMaintainer::new(Arc::clone(&loader), writer.clone()));
    let observer = Arc::new(RecordingObserver {
        hits: Mutex::new(Vec::new()),
    });
    maintainer.set_record_observer(observer.clone());

    let tree: Arc<dyn advance_shared_types::traits::AgentTreeSnapshot> =
        Arc::new(single_agent_tree("root", ws.clone()));
    let resolver = Arc::new(DefaultVirtualPathResolver::new(ws.clone(), tree));
    let emitter: Arc<dyn EventBusEmit> = Arc::new(TestEmitter::new());
    let sem = Arc::new(Semaphore::new(DEFAULT_FS_CONCURRENCY));

    let fs_write = FsWriteHandler {
        resolver: resolver.clone(),
        emitter: emitter.clone(),
        concurrency: sem.clone(),
        maintainer: maintainer.clone(),
        writer: writer.clone(),
        db_sync: None,
        workspace_root: None,
        agent_tree: None,
        git_sync: None,
    };
    let fs_update_meta = FsUpdateEntryMetaHandler {
        resolver: resolver.clone(),
        emitter: emitter.clone(),
        concurrency: sem.clone(),
        maintainer: maintainer.clone(),
    };

    // 1. Write a plain `.md` file without `---` frontmatter and a binary `.png` asset.
    let res = fs_write
        .call(
            ctx_for("root"),
            vec![
                Val::String("notes.md".into()),
                Val::List(
                    b"# Plain Notes\nBody text\n"
                        .iter()
                        .copied()
                        .map(Val::U8)
                        .collect(),
                ),
            ],
            1,
        )
        .await
        .unwrap();
    assert!(matches!(&res[0], Val::Result(Ok(None))));

    let png_bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let res = fs_write
        .call(
            ctx_for("root"),
            vec![
                Val::String("arch.png".into()),
                Val::List(png_bytes.iter().copied().map(Val::U8).collect()),
            ],
            1,
        )
        .await
        .unwrap();
    assert!(matches!(&res[0], Val::Result(Ok(None))));

    // Mandatory `.md` frontmatter invariant: writing a plain `.md` file without `---`
    // automatically materializes canonical YAML frontmatter on disk while preserving the
    // Markdown prose body below `---\n`, sharing the exact same entity `id` as `.meta.yaml`.
    let initial_notes_disk = std::fs::read_to_string(ws.join("notes.md")).unwrap();
    assert!(
        initial_notes_disk.starts_with("---\nid: e-"),
        "plain .md write must synthesize mandatory frontmatter:\n{initial_notes_disk}"
    );
    assert!(
        initial_notes_disk.ends_with("---\n# Plain Notes\nBody text\n"),
        "original Markdown body must remain intact after frontmatter:\n{initial_notes_disk}"
    );
    let (initial_fm, _) = parse_frontmatter(initial_notes_disk.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(
        initial_fm
            .fields
            .get(serde_yml::Value::String("type".into()))
            .and_then(|v| v.as_str()),
        Some("document")
    );
    assert_eq!(
        initial_fm
            .fields
            .get(serde_yml::Value::String("name".into()))
            .and_then(|v| v.as_str()),
        Some("notes")
    );
    assert_eq!(
        initial_fm
            .fields
            .get(serde_yml::Value::String("slug".into()))
            .and_then(|v| v.as_str()),
        Some("notes")
    );
    assert_eq!(
        initial_fm
            .fields
            .get(serde_yml::Value::String("description".into()))
            .and_then(|v| v.as_str()),
        Some("Plain Notes")
    );

    let meta_initial = maintainer.load(&ws).await.unwrap().unwrap();
    let notes_initial_id = meta_initial
        .entries
        .get("notes.md")
        .and_then(|e| e.id.clone())
        .expect("plain .md gets an entity id in .meta.yaml");
    assert_eq!(initial_fm.id(), Some(notes_initial_id.as_str()));
    let png_id = meta_initial
        .entries
        .get("arch.png")
        .and_then(|e| e.id.clone())
        .expect("binary asset gets an entity id in .meta.yaml");
    assert!(notes_initial_id.starts_with("e-"));
    assert!(png_id.starts_with("e-"));

    // Both plain `.md` and binary `.png` project into `EntityRow` via `SchemaEntityProjector`.
    let projector = SchemaEntityProjector::new(Arc::clone(&loader)).with_workspace_root(ws.clone());
    let now = Utc::now();
    let notes_rows = projector
        .project(
            "root",
            "notes.md",
            &std::fs::read(ws.join("notes.md")).unwrap(),
            now,
        )
        .unwrap();
    assert_eq!(notes_rows.len(), 1);
    assert_eq!(notes_rows[0].id.0, notes_initial_id);
    assert_eq!(notes_rows[0].r#type, "document");
    assert_eq!(notes_rows[0].fields["description"], "Plain Notes");
    assert_eq!(notes_rows[0].fields["slug"], "notes");

    let png_rows = projector.project("root", "arch.png", b"", now).unwrap();
    assert_eq!(png_rows.len(), 1);
    assert_eq!(png_rows[0].id.0, png_id);
    assert_eq!(png_rows[0].r#type, "asset");

    // 2. Later, `notes.md` gains `---` frontmatter WITHOUT specifying `id`:
    //    it MUST inherit `notes_initial_id` and sync `type`/`title`/`tags` into `.meta.yaml`!
    let upgraded_md = b"---\ntype: project\ntitle: Unified Notes\ntags:\n  - core\ndescription: Upgraded summary\n---\n# Plain Notes\nBody text\n";
    let res = fs_write
        .call(
            ctx_for("root"),
            vec![
                Val::String("notes.md".into()),
                Val::List(upgraded_md.iter().copied().map(Val::U8).collect()),
            ],
            1,
        )
        .await
        .unwrap();
    assert!(matches!(&res[0], Val::Result(Ok(None))));

    let disk_notes = std::fs::read(ws.join("notes.md")).unwrap();
    let (fm_doc, _) = parse_frontmatter(&disk_notes).unwrap().unwrap();
    assert_eq!(
        fm_doc.id(),
        Some(notes_initial_id.as_str()),
        "frontmatter must reuse existing .meta.yaml id without split"
    );

    let meta_after = maintainer.load(&ws).await.unwrap().unwrap();
    let notes_entry = meta_after.entries.get("notes.md").unwrap();
    assert_eq!(notes_entry.id.as_deref(), Some(notes_initial_id.as_str()));
    assert_eq!(notes_entry.r#type, "project");
    assert_eq!(notes_entry.name, "Unified Notes");
    assert_eq!(notes_entry.description, "Upgraded summary");
    assert_eq!(notes_entry.tags, vec!["core".to_string()]);

    // 3. Updating `.meta.yaml` via `fs.update-entry-meta` syncs back to frontmatter + notifies observer!
    let res = fs_update_meta
        .call(
            ctx_for("root"),
            vec![
                Val::String(".".into()),
                Val::String("notes.md".into()),
                Val::String("Edited via meta API".into()),
                Val::List(vec![Val::String("synced".into())]),
            ],
            1,
        )
        .await
        .unwrap();
    assert!(matches!(&res[0], Val::Result(Ok(None))));

    let disk_after_meta = std::fs::read(ws.join("notes.md")).unwrap();
    let (fm_after_meta, _) = parse_frontmatter(&disk_after_meta).unwrap().unwrap();
    assert_eq!(
        fm_after_meta
            .fields
            .get(serde_yml::Value::String("description".into()))
            .and_then(|v| v.as_str()),
        Some("Edited via meta API")
    );
    let projected_after = project_entry_with_meta(
        Some(&disk_after_meta),
        maintainer
            .load(&ws)
            .await
            .unwrap()
            .unwrap()
            .entries
            .get("notes.md"),
        &loader.current(),
        "root",
        "notes.md",
        now,
    )
    .unwrap();
    assert_eq!(projected_after[0].id.0, notes_initial_id);
    assert_eq!(
        projected_after[0].fields["description"],
        "Edited via meta API"
    );
    assert_eq!(
        projected_after[0].fields["tags"],
        serde_json::json!(["synced"])
    );

    // Observer received notifications for plain .md, binary .png, upgraded .md, and update-entry-meta.
    let hits = observer.hits.lock().unwrap().clone();
    assert!(hits.iter().any(|(_, p)| p == "arch.png"), "{hits:?}");
    assert!(
        hits.iter().filter(|(_, p)| p == "notes.md").count() >= 3,
        "{hits:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn operator_vault_create_edit_move_copy_delete_preserves_full_single_track_meta() {
    use cap_fs::operator::{CopyItem, FilesDelete, FilesDeleteItem, FilesMoveItem, WriteIntent};
    use common::{operator_actor, OperatorHarness};

    let h = OperatorHarness::open().await;

    // 1. Human creates a `.md` file with canonical frontmatter and uploads a `.png` asset.
    let md_v1 = b"---\nname: roadmap\nslug: roadmap\ndescription: Initial roadmap\ntype: document\nlifecycle: active\n---\n\n# Roadmap\n";
    let created_md = h
        .upload("roadmap.md", WriteIntent::Create, None, md_v1)
        .await
        .unwrap();
    h.upload(
        "diagram.png",
        WriteIntent::Create,
        None,
        &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
    )
    .await
    .unwrap();

    let meta1 =
        MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
            .unwrap();
    let md_entry1 = meta1.entries.get("roadmap.md").unwrap();
    let png_entry1 = meta1.entries.get("diagram.png").unwrap();
    let md_id = md_entry1.id.clone().expect("roadmap.md has entity id");
    let png_id = png_entry1.id.clone().expect("diagram.png has entity id");
    assert!(md_id.starts_with("e-"));
    assert!(png_id.starts_with("e-"));
    assert_eq!(md_entry1.r#type, "document");
    assert_eq!(png_entry1.r#type, "asset");
    assert_eq!(md_entry1.slug, "roadmap");
    assert_eq!(png_entry1.slug, "diagram");

    // 2. Human edits frontmatter in Vault -> `.meta.yaml` syncs updated title/description/tags while keeping `md_id`.
    let md_v2 = b"---\nname: Q4 Roadmap\nslug: roadmap\ndescription: Updated Q4 summary\ntype: project\ntags:\n  - q4\nlifecycle: active\n---\n\n# Roadmap\n";
    h.upload("roadmap.md", WriteIntent::Edit, created_md.oid, md_v2)
        .await
        .unwrap();
    let meta2 =
        MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
            .unwrap();
    let md_entry2 = meta2.entries.get("roadmap.md").unwrap();
    assert_eq!(md_entry2.id.as_deref(), Some(md_id.as_str()));
    assert_eq!(md_entry2.name, "Q4 Roadmap");
    assert_eq!(md_entry2.description, "Updated Q4 summary");
    assert_eq!(md_entry2.r#type, "project");
    assert_eq!(md_entry2.tags, vec!["q4".to_string()]);

    // 3. Human copies `diagram.png` -> `diagram-copy.png` receives a fresh entity id in `.meta.yaml`.
    h.core
        .copy_items(
            &operator_actor(),
            &[CopyItem {
                from: "diagram.png".into(),
                to: "diagram-copy.png".into(),
            }],
        )
        .await
        .unwrap();
    let meta3 =
        MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
            .unwrap();
    let png_copy = meta3
        .entries
        .get("diagram-copy.png")
        .expect("copied asset has .meta.yaml entry");
    assert!(png_copy.id.as_deref().unwrap_or_default().starts_with("e-"));
    assert_ne!(
        png_copy.id,
        Some(png_id.clone()),
        "copy must mint a distinct entity id"
    );
    assert_eq!(png_copy.r#type, "asset");

    // 4. Human renames `roadmap.md` -> `roadmap-2027.md`: `id`, `slug`, `type`, `tags`, `lifecycle` all survive!
    h.core
        .move_items(
            &operator_actor(),
            &[FilesMoveItem {
                from: "roadmap.md".into(),
                to: "roadmap-2027.md".into(),
                base_oid: None,
            }],
        )
        .await
        .unwrap();
    let meta4 =
        MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
            .unwrap();
    assert!(!meta4.entries.contains_key("roadmap.md"));
    let moved_md = meta4.entries.get("roadmap-2027.md").unwrap();
    assert_eq!(moved_md.id.as_deref(), Some(md_id.as_str()));
    assert_eq!(moved_md.r#type, "project");
    assert_eq!(moved_md.tags, vec!["q4".to_string()]);

    // 5. Human deletes `diagram-copy.png` -> entry is removed from `.meta.yaml` too.
    h.core
        .delete(
            &operator_actor(),
            &FilesDelete {
                items: vec![FilesDeleteItem {
                    path: "diagram-copy.png".into(),
                    base_oid: None,
                }],
                recursive: false,
                include_uncommitted: true,
                confirm_unversioned: true,
            },
        )
        .await
        .unwrap();
    let meta5 =
        MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
            .unwrap();
    assert!(!meta5.entries.contains_key("diagram-copy.png"));
    assert_eq!(
        meta5
            .entries
            .get("diagram.png")
            .and_then(|e| e.id.as_deref()),
        Some(png_id.as_str())
    );
}

#[derive(Default)]
struct DetailedCaptureObserver {
    events: Mutex<Vec<(String, String)>>,
    enrichments: Mutex<Vec<(Vec<String>, bool)>>,
}

#[async_trait::async_trait]
impl RecordObserver for DetailedCaptureObserver {
    async fn record_file_changed(&self, _agent_id: &str, path: &str) {
        self.events
            .lock()
            .unwrap()
            .push(("fs_write".into(), path.to_string()));
    }

    async fn record_file_changed_from(&self, change: cap_fs::RecordChange<'_>) {
        self.events
            .lock()
            .unwrap()
            .push((change.op.to_string(), change.index_path.to_string()));
    }
}

impl cap_fs::EnrichmentObserver for DetailedCaptureObserver {
    fn enqueue_enrichment(&self, paths: Vec<String>, force: bool) {
        self.enrichments.lock().unwrap().push((paths, force));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn boundary_1_external_delete_lazy_ghost_prune_and_commit_external_syncs_meta_and_observer() {
    use cap_fs::operator::{
        FilesDelete, FilesDeleteItem, FilesExternalItem, FilesMkdir, ListQuery, WriteIntent,
    };
    use common::{operator_actor, OperatorHarness};

    let h = OperatorHarness::open().await;
    let obs = Arc::new(DetailedCaptureObserver::default());
    h.maintainer
        .set_record_observer(Arc::clone(&obs) as Arc<dyn RecordObserver>);

    h.upload(
        "keep.md",
        WriteIntent::Create,
        None,
        b"---\nname: keep\nslug: keep\ndescription: Keep file\ntype: document\nlifecycle: active\n---\n# Keep\n",
    )
    .await
    .unwrap();
    h.upload(
        "ghost_finder.md",
        WriteIntent::Create,
        None,
        b"---\nname: ghost\nslug: ghost\ndescription: Ghost file\ntype: document\nlifecycle: active\n---\n# Ghost\n",
    )
    .await
    .unwrap();
    h.upload(
        "ghost_ext.png",
        WriteIntent::Create,
        None,
        &[0x89, b'P', b'N', b'G'],
    )
    .await
    .unwrap();

    // Create a subfolder with a nested file and delete the folder recursively.
    h.core
        .mkdir(
            &operator_actor(),
            &FilesMkdir {
                path: "folder_del".into(),
                parents: true,
            },
        )
        .await
        .unwrap();
    h.upload(
        "folder_del/child.md",
        WriteIntent::Create,
        None,
        b"---\nname: child\nslug: child\ndescription: Child\ntype: document\nlifecycle: active\n---\n# Child\n",
    )
    .await
    .unwrap();
    obs.events.lock().unwrap().clear();

    // (a) Silent Finder / Terminal deletion while daemon stays running -> `list` prunes ghost entry
    // from `.meta.yaml` immediately and emits `user_delete` to `RecordObserver`.
    std::fs::remove_file(h.home.join("ghost_finder.md")).unwrap();
    let listing = h.core.list(&ListQuery::default()).unwrap();
    assert!(listing.entries.iter().all(|e| e.name != "ghost_finder.md"));
    // Allow the spawned record observer notification from sync `list()` to settle.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let meta_after_list =
        MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
            .unwrap();
    assert!(
        !meta_after_list.entries.contains_key("ghost_finder.md"),
        "list() lazy ghost prune must remove deleted file from .meta.yaml"
    );
    assert!(
        obs.events
            .lock()
            .unwrap()
            .iter()
            .any(|(op, p)| op == "user_delete" && p == "ghost_finder.md"),
        "list() lazy ghost prune must notify RecordObserver"
    );

    // (b) `commit_external` on an externally deleted non-md file removes `.meta.yaml` entry and notifies observer.
    std::fs::remove_file(h.home.join("ghost_ext.png")).unwrap();
    h.core
        .commit_external(
            &operator_actor(),
            &[FilesExternalItem {
                path: "ghost_ext.png".into(),
                oid: None,
            }],
        )
        .await
        .unwrap();
    let meta_after_ext =
        MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
            .unwrap();
    assert!(
        !meta_after_ext.entries.contains_key("ghost_ext.png"),
        "commit_external deletion must remove entry from .meta.yaml"
    );
    assert!(
        obs.events
            .lock()
            .unwrap()
            .iter()
            .any(|(op, p)| op == "user_delete" && p == "ghost_ext.png"),
        "commit_external deletion must notify RecordObserver"
    );

    // (c) Recursive folder deletion notifies `user_delete` on `"folder_del"` (which cascades to
    // `"folder_del/*"` in `SqliteEntityIndex::delete_path`) and removes `"folder_del"` from root `.meta.yaml`.
    h.core
        .delete(
            &operator_actor(),
            &FilesDelete {
                items: vec![FilesDeleteItem {
                    path: "folder_del".into(),
                    base_oid: None,
                }],
                recursive: true,
                include_uncommitted: true,
                confirm_unversioned: true,
            },
        )
        .await
        .unwrap();
    assert!(
        obs.events
            .lock()
            .unwrap()
            .iter()
            .any(|(op, p)| op == "user_delete" && p == "folder_del"),
        "folder deletion must emit user_delete for folder prefix"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn boundary_2_reconcile_vault_normalizes_legacy_md_repairs_meta_prunes_ghosts_and_is_idempotent(
) {
    use cap_fs::operator::VaultReconcileOptions;
    use common::{operator_actor, OperatorHarness};

    let h = OperatorHarness::open().await;
    let obs = Arc::new(DetailedCaptureObserver::default());
    h.maintainer
        .set_record_observer(Arc::clone(&obs) as Arc<dyn RecordObserver>);
    h.maintainer
        .set_enrichment_observer(Arc::clone(&obs) as Arc<dyn cap_fs::EnrichmentObserver>);

    // Simulate a legacy pre-upgrade Vault directly on disk:
    // 1. Plain `.md` without frontmatter, with pre-existing `.meta.yaml` id + tags.
    std::fs::write(
        h.home.join("legacy_plain.md"),
        b"# Legacy Architecture\nDetailed legacy prose.\n",
    )
    .unwrap();
    // 2. Foreign Obsidian `.md` with non-`e-` id, undeclared `type`, and comma-separated string `tags`.
    std::fs::create_dir_all(h.home.join("obsidian")).unwrap();
    std::fs::write(
        h.home.join("obsidian/daily.md"),
        b"---\nid: 999\ntype: obsidian-daily\ntitle: Daily Journal\ntags: work, research\n---\n# Morning\nNotes here.\n",
    )
    .unwrap();
    // 3. Legacy `.md` starting with a Markdown `---` horizontal rule (non-YAML prose).
    std::fs::write(
        h.home.join("thematic.md"),
        b"---\nNot YAML at all, just prose between rules!\n---\n# Real Body\n",
    )
    .unwrap();
    // 4. Legacy binary `.png` asset with NO `.meta.yaml` at all.
    std::fs::create_dir_all(h.home.join("assets")).unwrap();
    std::fs::write(h.home.join("assets/photo.png"), &[0x89, b'P', b'N', b'G']).unwrap();
    // 5. Root `.meta.yaml` containing a ghost entry `vanished.pdf` plus pre-existing metadata for `legacy_plain.md`.
    std::fs::write(
        h.home.join(".meta.yaml"),
        b"_scope:\n  description: \"workspace\"\nvanished.pdf:\n  id: e-01JGHOST000000000000000000\n  name: vanished\n  slug: vanished\n  description: gone\n  type: asset\nlegacy_plain.md:\n  id: e-01JLEGACYID000000000000001\n  name: legacy_plain\n  slug: legacy-plain\n  description: \"[pending] legacy_plain.md\"\n  type: document\n  tags:\n    - legacy-tag\n",
    )
    .unwrap();

    let first = h
        .core
        .reconcile_vault(&operator_actor(), &VaultReconcileOptions::default())
        .await
        .unwrap();
    assert_eq!(first.ghost_meta_pruned, 1);
    assert_eq!(first.frontmatter_normalized, 3);
    assert!(first.meta_entries_repaired >= 4);
    assert!(first.commit_sha.is_some());

    // `legacy_plain.md` inherited `e-01JLEGACYID000000000000001` & `legacy-tag`, extracted `Legacy Architecture`, and kept prose 100%!
    let legacy_after = std::fs::read_to_string(h.home.join("legacy_plain.md")).unwrap();
    assert!(
        legacy_after.ends_with("---\n# Legacy Architecture\nDetailed legacy prose.\n"),
        "legacy prose must remain untouched:\n{legacy_after}"
    );
    let (legacy_fm, _) = parse_frontmatter(legacy_after.as_bytes()).unwrap().unwrap();
    assert_eq!(legacy_fm.id(), Some("e-01JLEGACYID000000000000001"));
    assert_eq!(
        legacy_fm
            .fields
            .get(serde_yml::Value::String("description".into()))
            .and_then(|v| v.as_str()),
        Some("Legacy Architecture")
    );

    // `obsidian/daily.md` preserved `external_id: 999`, coerced `tags` to list, and preserved prose!
    let obs_after = std::fs::read_to_string(h.home.join("obsidian/daily.md")).unwrap();
    assert!(obs_after.ends_with("---\n# Morning\nNotes here.\n"));
    let (obs_fm, _) = parse_frontmatter(obs_after.as_bytes()).unwrap().unwrap();
    assert!(obs_fm.id().unwrap().starts_with("e-"));
    assert!(obs_fm
        .fields
        .contains_key(serde_yml::Value::String("external_id".into())));

    // `assets/.meta.yaml` was backfilled and `assets/photo.png` was queued for enrichment (`force == true`).
    let assets_meta =
        MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join("assets/.meta.yaml")).unwrap())
            .unwrap();
    let photo_entry = assets_meta.entries.get("photo.png").unwrap();
    assert!(photo_entry.id.as_deref().unwrap().starts_with("e-"));
    assert_eq!(photo_entry.description, "[pending] photo.png");
    let enrich_calls = obs.enrichments.lock().unwrap().clone();
    assert!(
        enrich_calls
            .iter()
            .any(|(paths, force)| *force && paths.iter().any(|p| p == "assets/photo.png")),
        "expected assets/photo.png in forced enrichment queue: {enrich_calls:?}"
    );

    // Running `reconcile_vault` a SECOND time must be strictly idempotent (0 rewrites, 0 commits)!
    let second = h
        .core
        .reconcile_vault(&operator_actor(), &VaultReconcileOptions::default())
        .await
        .unwrap();
    assert_eq!(second.ghost_meta_pruned, 0);
    assert_eq!(second.frontmatter_normalized, 0);
    assert_eq!(second.meta_entries_repaired, 0);
    assert_eq!(second.commit_sha, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn boundary_4_external_upload_and_batch_folder_import_normalizes_md_and_queues_enrichment() {
    use cap_fs::operator::{FileUploadHandle, FileWriteTarget, FilesCommitBatch, WriteIntent};
    use common::{operator_actor, OperatorHarness};

    let h = OperatorHarness::open().await;
    let obs = Arc::new(DetailedCaptureObserver::default());
    h.maintainer
        .set_record_observer(Arc::clone(&obs) as Arc<dyn RecordObserver>);
    h.maintainer
        .set_enrichment_observer(Arc::clone(&obs) as Arc<dyn cap_fs::EnrichmentObserver>);

    // 1. Single external `.md` file import (`WriteIntent::Upload`) without frontmatter:
    let raw_md = b"# Imported Spec\nExternal document body.\n";
    let res = h
        .upload("imported_spec.md", WriteIntent::Upload, None, raw_md)
        .await
        .unwrap();
    let disk_md = std::fs::read(h.home.join("imported_spec.md")).unwrap();
    assert!(
        disk_md.starts_with(b"---\nid: e-"),
        "external Upload .md must gain canonical frontmatter"
    );
    assert!(String::from_utf8_lossy(&disk_md)
        .ends_with("---\n# Imported Spec\nExternal document body.\n"));
    assert_eq!(res.size, Some(disk_md.len() as u64));
    assert_eq!(res.oid, Some(advance_git::blob_oid_of_bytes(&disk_md)));

    // 2. Folder batch import (`commit_batch`) with frontmatter-less untitled `.md` + `.pdf` binary:
    let actor = operator_actor();
    let batch_id = "import-folder-batch-1".to_string();
    for (path, payload) in [
        (
            "bundle/notes_no_heading.md",
            b"plain imported text without h1" as &[u8],
        ),
        ("bundle/invoice.pdf", b"%PDF-1.4 fake invoice"),
    ] {
        let target = FileWriteTarget {
            path: path.into(),
            intent: WriteIntent::Upload,
            base_oid: None,
            expected_bytes: Some(payload.len() as u64),
            batch: Some(batch_id.clone()),
        };
        let sink = h.core.begin_upload(&actor, &target).unwrap();
        std::fs::write(&sink.staging_path, payload).unwrap();
        let staged = h
            .core
            .finish_upload(
                &actor,
                &target,
                FileUploadHandle {
                    token: sink.handle.token,
                },
            )
            .await
            .unwrap();
        assert!(staged.size.unwrap() >= payload.len() as u64);
    }
    h.core
        .commit_batch(
            &actor,
            &FilesCommitBatch {
                batch: batch_id,
                mkdirs: vec!["bundle".into()],
                parents: true,
            },
        )
        .await
        .unwrap();

    let bundle_md = std::fs::read_to_string(h.home.join("bundle/notes_no_heading.md")).unwrap();
    assert!(bundle_md.starts_with("---\nid: e-"));
    assert!(bundle_md.ends_with("---\nplain imported text without h1"));

    let bundle_meta =
        MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join("bundle/.meta.yaml")).unwrap())
            .unwrap();
    assert!(bundle_meta.entries.contains_key("notes_no_heading.md"));
    assert!(bundle_meta.entries.contains_key("invoice.pdf"));

    let enrich = obs.enrichments.lock().unwrap().clone();
    assert!(
        enrich
            .iter()
            .any(|(paths, force)| !*force && paths.iter().any(|p| p == "bundle/invoice.pdf")),
        "external folder import must auto-enqueue [pending] files for background LLM/VLM enrichment: {enrich:?}"
    );
}
