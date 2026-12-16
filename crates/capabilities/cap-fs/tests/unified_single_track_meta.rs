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
                Val::List(b"# Plain Notes\nBody text\n".iter().copied().map(Val::U8).collect()),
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
    assert_eq!(projected_after[0].fields["description"], "Edited via meta API");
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
    use cap_fs::operator::{
        CopyItem, FilesDelete, FilesDeleteItem, FilesMoveItem, WriteIntent,
    };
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

    let meta1 = MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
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
    let meta2 = MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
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
    let meta3 = MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
        .unwrap();
    let png_copy = meta3
        .entries
        .get("diagram-copy.png")
        .expect("copied asset has .meta.yaml entry");
    assert!(png_copy.id.as_deref().unwrap_or_default().starts_with("e-"));
    assert_ne!(png_copy.id, Some(png_id.clone()), "copy must mint a distinct entity id");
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
    let meta4 = MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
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
    let meta5 = MetaMaintainer::parse_meta_bytes(&std::fs::read(h.home.join(".meta.yaml")).unwrap())
        .unwrap();
    assert!(!meta5.entries.contains_key("diagram-copy.png"));
    assert_eq!(meta5.entries.get("diagram.png").and_then(|e| e.id.as_deref()), Some(png_id.as_str()));
}
