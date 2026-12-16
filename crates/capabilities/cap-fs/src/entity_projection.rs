//! Frontmatter → [`EntityRow`] projection: the ONE
//! function that turns a normalized document into index rows, used by the `fs.write` SQL leg,
//! by the index rebuild scanner (through [`SchemaEntityProjector`]) and by cap-data.

use std::sync::Arc;

use advance_shared_types::entity::{
    EntityId, EntityKind, EntityProjector, EntityRow, ENTITY_ID_PREFIX,
};
use chrono::{DateTime, Utc};
use serde_yml::{Mapping, Value};
use sha2::{Digest, Sha256};

use crate::frontmatter::{is_valid_entity_id_str, parse_frontmatter, FrontmatterDoc};
use crate::meta_maintainer::EntryMetaValues;
use crate::meta_schema::{entity_type, is_markdown_name, MetaSchema, MetaSchemaLoader};
use crate::schema_v2::{parse_datetime, yaml_to_json};

const INDEX_MD: &str = "index.md";

/// Project a document at workspace-relative `path` for `agent_id`.
///
/// The file-level record becomes a `File` row (or a `Dir` row keyed by the directory path when
/// the file is `index.md`); each inline item becomes an `Item` row anchored by its id, with
/// `inherit` fields filled from the file record (effective values). Records without an `id`
/// are skipped (a document that never went through `normalize`).
pub fn project_entities(
    doc: &FrontmatterDoc,
    schema: &MetaSchema,
    agent_id: &str,
    path: &str,
    updated_at: DateTime<Utc>,
) -> Vec<EntityRow> {
    let mut rows = Vec::with_capacity(1 + doc.items.len());
    let Some(file_id) = doc.id() else {
        return rows;
    };
    let (kind, row_path) = match dir_of_index(path) {
        Some(dir) => (EntityKind::Dir, dir),
        None => (EntityKind::File, path.to_string()),
    };
    rows.push(row_from(
        &doc.fields,
        schema,
        agent_id,
        &row_path,
        kind,
        None,
        None,
        updated_at,
    ));
    let inherited = schema.inherited_fields();
    for item in &doc.items {
        let Some(_) = item.get(Value::String("id".into())).and_then(Value::as_str) else {
            continue;
        };
        let mut effective = item.clone();
        for f in &inherited {
            let k = Value::String(f.clone());
            if !effective.contains_key(&k) {
                if let Some(v) = doc.fields.get(&k) {
                    effective.insert(k, v.clone());
                }
            }
        }
        let anchor = effective
            .get(Value::String("id".into()))
            .and_then(Value::as_str)
            .map(|s| EntityId(s.to_string()));
        rows.push(row_from(
            &effective,
            schema,
            agent_id,
            &row_path,
            EntityKind::Item,
            anchor,
            Some(EntityId(file_id.to_string())),
            updated_at,
        ));
    }
    rows
}

/// `Some(dir)` when `path` names a directory's `index.md` (`launch/index.md` → `launch`;
/// a top-level `index.md` → `""`).
pub fn dir_of_index(path: &str) -> Option<String> {
    let trimmed = path.trim_start_matches('/');
    if trimmed == INDEX_MD {
        return Some(String::new());
    }
    trimmed
        .strip_suffix(&format!("/{INDEX_MD}"))
        .map(|d| d.to_string())
}

#[allow(clippy::too_many_arguments)]
fn row_from(
    record: &Mapping,
    schema: &MetaSchema,
    agent_id: &str,
    path: &str,
    kind: EntityKind,
    anchor: Option<EntityId>,
    parent: Option<EntityId>,
    updated_at: DateTime<Utc>,
) -> EntityRow {
    let get = |k: &str| record.get(Value::String(k.to_string()));
    let text = |k: &str| get(k).and_then(Value::as_str).map(str::to_string);
    let when = |k: &str| get(k).and_then(Value::as_str).and_then(parse_datetime);
    let mut fields = serde_json::Map::new();
    for (k, v) in record {
        if let Some(name) = k.as_str() {
            if name == "items" {
                continue;
            }
            fields.insert(name.to_string(), yaml_to_json(v));
        }
    }
    EntityRow {
        id: EntityId(text("id").unwrap_or_default()),
        agent_id: agent_id.to_string(),
        path: path.to_string(),
        anchor,
        parent,
        kind,
        r#type: text("type").unwrap_or_else(|| {
            if kind == EntityKind::Dir {
                "collection".to_string()
            } else {
                "document".to_string()
            }
        }),
        title: text("title").or_else(|| text("name")),
        aspects: schema.aspects_of(record),
        status: text("status"),
        due_at: when("due"),
        starts_at: when("starts"),
        ends_at: when("ends"),
        priority: get("priority").and_then(Value::as_i64),
        fields: serde_json::Value::Object(fields),
        updated_at,
    }
}

/// Deterministic fallback entity id (`e-` + 26 hex chars) for a `.meta.yaml` entry created
/// before unified `entry.id` minting so read-only boot seeding assigns a stable id without
/// mutating disk.
pub fn deterministic_meta_entity_id(agent_id: &str, path: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"advance-unified-meta-entity-v1\0");
    h.update(agent_id.as_bytes());
    h.update(b"\0");
    h.update(path.trim_start_matches('/').as_bytes());
    let digest = h.finalize();
    let mut hex = String::with_capacity(26);
    for byte in &digest[..13] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("{ENTITY_ID_PREFIX}{hex}")
}

/// Merge `.meta.yaml` progressive-loading fields (`id`, `name`, `slug`, `description`, `type`,
/// `tags`, `lifecycle`) as defaults into a frontmatter file record whenever the frontmatter
/// itself omits them, eliminating any dual-track gap between `.meta.yaml` and `entity_index`.
fn merge_meta_defaults_into_doc(
    doc: &mut FrontmatterDoc,
    meta: &EntryMetaValues,
    agent_id: &str,
    path: &str,
) {
    let insert_str_if_absent = |fields: &mut Mapping, k: &str, v: &str| {
        if !v.is_empty() && !fields.contains_key(Value::String(k.to_string())) {
            fields.insert(Value::String(k.to_string()), Value::String(v.to_string()));
        }
    };
    if doc.id().is_none() {
        let fallback_id = meta
            .id
            .as_deref()
            .filter(|s| is_valid_entity_id_str(s))
            .map(str::to_string)
            .unwrap_or_else(|| deterministic_meta_entity_id(agent_id, path));
        doc.fields
            .insert(Value::String("id".into()), Value::String(fallback_id));
    }
    insert_str_if_absent(&mut doc.fields, "name", &meta.name);
    insert_str_if_absent(&mut doc.fields, "slug", &meta.slug);
    insert_str_if_absent(&mut doc.fields, "description", &meta.description);
    insert_str_if_absent(&mut doc.fields, "type", &meta.r#type);
    if let Some(lc) = meta.lifecycle.as_deref() {
        insert_str_if_absent(&mut doc.fields, "lifecycle", lc);
    }
    if !meta.tags.is_empty() && !doc.fields.contains_key(Value::String("tags".into())) {
        doc.fields.insert(
            Value::String("tags".into()),
            Value::Sequence(meta.tags.iter().map(|t| Value::String(t.clone())).collect()),
        );
    }
}

/// Unified single-track projection for any workspace file (`.md` with frontmatter, `.md`
/// without frontmatter, or non-`.md` asset) combining raw file bytes and its `.meta.yaml` entry.
pub fn project_entry_with_meta(
    bytes: Option<&[u8]>,
    meta_entry: Option<&EntryMetaValues>,
    schema: &MetaSchema,
    agent_id: &str,
    path: &str,
    updated_at: DateTime<Utc>,
) -> Result<Vec<EntityRow>, String> {
    let trimmed_path = path.trim_start_matches('/');
    if is_markdown_name(trimmed_path) {
        if let Some(raw) = bytes {
            if let Some((mut doc, _)) = parse_frontmatter(raw).map_err(|e| e.to_string())? {
                if let Some(meta) = meta_entry {
                    merge_meta_defaults_into_doc(&mut doc, meta, agent_id, trimmed_path);
                }
                return Ok(project_entities(
                    &doc,
                    schema,
                    agent_id,
                    trimmed_path,
                    updated_at,
                ));
            }
        }
    }
    // Plain Markdown (without `---` frontmatter) or non-Markdown asset: project directly from
    // the directory `.meta.yaml` entry when present (skipping directory `collection` entries).
    let Some(meta) = meta_entry else {
        return Ok(Vec::new());
    };
    if meta.r#type == "collection" || meta.extra.get("is_dir") == Some(&Value::Bool(true)) {
        return Ok(Vec::new());
    }
    let id = meta
        .id
        .as_deref()
        .filter(|s| is_valid_entity_id_str(s))
        .map(str::to_string)
        .unwrap_or_else(|| deterministic_meta_entity_id(agent_id, trimmed_path));
    let resolved_type = if meta.r#type.is_empty() {
        entity_type(trimmed_path, false, None)
    } else {
        meta.r#type.clone()
    };
    let mut record = Mapping::new();
    record.insert(Value::String("id".into()), Value::String(id));
    if !meta.name.is_empty() {
        record.insert(
            Value::String("name".into()),
            Value::String(meta.name.clone()),
        );
    }
    if !meta.slug.is_empty() {
        record.insert(
            Value::String("slug".into()),
            Value::String(meta.slug.clone()),
        );
    }
    if !meta.description.is_empty() {
        record.insert(
            Value::String("description".into()),
            Value::String(meta.description.clone()),
        );
    }
    record.insert(Value::String("type".into()), Value::String(resolved_type));
    if !meta.tags.is_empty() {
        record.insert(
            Value::String("tags".into()),
            Value::Sequence(meta.tags.iter().map(|t| Value::String(t.clone())).collect()),
        );
    }
    if let Some(lc) = &meta.lifecycle {
        record.insert(Value::String("lifecycle".into()), Value::String(lc.clone()));
    }
    for (k, v) in &meta.extra {
        if k != "is_dir" && !record.contains_key(Value::String(k.clone())) {
            record.insert(Value::String(k.clone()), v.clone());
        }
    }
    let doc = FrontmatterDoc {
        fields: record,
        items: Vec::new(),
    };
    Ok(project_entities(
        &doc,
        schema,
        agent_id,
        trimmed_path,
        updated_at,
    ))
}

/// Parse + project raw file bytes (no normalization — the file is taken as it is on disk).
pub fn project_bytes(
    bytes: &[u8],
    schema: &MetaSchema,
    agent_id: &str,
    path: &str,
    updated_at: DateTime<Utc>,
) -> Result<Vec<EntityRow>, String> {
    match parse_frontmatter(bytes).map_err(|e| e.to_string())? {
        Some((doc, _)) => Ok(project_entities(&doc, schema, agent_id, path, updated_at)),
        None => Ok(Vec::new()),
    }
}

/// The production [`EntityProjector`]: projects with the live workspace schema, optionally
/// consulting directory `.meta.yaml` sidecars under `workspace_root` for unified single-track
/// projection across Frontmatter `.md`, plain `.md`, and non-`.md` (`asset`) files.
pub struct SchemaEntityProjector {
    loader: Arc<MetaSchemaLoader>,
    workspace_root: Option<std::path::PathBuf>,
}

impl SchemaEntityProjector {
    pub fn new(loader: Arc<MetaSchemaLoader>) -> Self {
        Self {
            loader,
            workspace_root: None,
        }
    }

    pub fn with_workspace_root(mut self, workspace_root: std::path::PathBuf) -> Self {
        self.workspace_root = Some(workspace_root);
        self
    }

    fn load_meta_entry(&self, path: &str) -> Option<EntryMetaValues> {
        let root = self.workspace_root.as_ref()?;
        let rel = path.trim_start_matches('/');
        let abs = root.join(rel);
        let parent = abs.parent()?;
        let name = abs.file_name()?.to_str()?;
        let meta_bytes = std::fs::read(parent.join(".meta.yaml")).ok()?;
        let mut mf = crate::meta_maintainer::MetaMaintainer::parse_meta_bytes(&meta_bytes).ok()?;
        mf.entries.remove(name)
    }
}

impl EntityProjector for SchemaEntityProjector {
    fn project(
        &self,
        agent_id: &str,
        path: &str,
        bytes: &[u8],
        updated_at: DateTime<Utc>,
    ) -> Result<Vec<EntityRow>, String> {
        let schema = self.loader.current();
        let meta_entry = self.load_meta_entry(path);
        if meta_entry.is_some() {
            let md_bytes = if is_markdown_name(path) {
                Some(bytes)
            } else {
                None
            };
            return project_entry_with_meta(
                md_bytes,
                meta_entry.as_ref(),
                &schema,
                agent_id,
                path,
                updated_at,
            );
        }
        if is_markdown_name(path) {
            project_bytes(bytes, &schema, agent_id, path, updated_at)
        } else {
            Ok(Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_md_maps_to_its_directory() {
        assert_eq!(dir_of_index("launch/index.md"), Some("launch".into()));
        assert_eq!(dir_of_index("/index.md"), Some(String::new()));
        assert_eq!(dir_of_index("launch.md"), None);
        assert_eq!(dir_of_index("a/b/notes.md"), None);
    }
}
