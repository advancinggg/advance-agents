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

    // Plain `.md` bytes on disk remain pure Markdown (no forced frontmatter injection).
    assert_eq!(
        std::fs::read_to_string(ws.join("notes.md")).unwrap(),
        "# Plain Notes\nBody text\n"
    );

    let meta_initial = maintainer.load(&ws).await.unwrap().unwrap();
    let notes_initial_id = meta_initial
        .entries
        .get("notes.md")
        .and_then(|e| e.id.clone())
        .expect("plain .md gets an entity id in .meta.yaml");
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
