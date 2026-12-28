//! Frontmatter codec: parse a `.md` file's leading
//! `---` block into a [`FrontmatterDoc`], serialize it back in ONE canonical style, and
//! `normalize` a write (validate against the meta-schema, assign ids, enforce transitions,
//! recompute derived fields, check `ensure`) while preserving the body bytes exactly.
//!
//! The frontmatter block is machine-owned: key order follows [`CANONICAL_HEAD`], then declared
//! aspect fields alphabetically, then undeclared keys alphabetically, `items` last; comments
//! are not preserved; scalars are quoted only when YAML needs it. `parse(canonical(x)) == x`
//! and `canonical(canonical(x)) == canonical(x)`.
//!
//! Bounds: block ≤ [`MAX_FRONTMATTER_BLOCK_BYTES`], `items` ≤ [`MAX_ITEMS_PER_FILE`], nesting
//! one level (an item cannot carry `items`), YAML aliases rejected, nesting depth guarded.

use std::collections::BTreeMap;

use advance_shared_types::entity::ENTITY_ID_PREFIX;
use advance_shared_types::yaml_guard::{yaml_has_alias_refs, yaml_nesting_within_bound};
use chrono::{DateTime, Utc};
use serde_yml::{Mapping, Value};

use crate::meta_schema::{FieldSpec, FieldType, MetaSchema};
use crate::schema_v2::{
    eval_expr, format_datetime, parse_datetime, parse_duration, Cmp, DeriveElse,
};

/// Maximum size of the frontmatter block (between the delimiters).
pub const MAX_FRONTMATTER_BLOCK_BYTES: usize = 256 * 1024;
/// Maximum number of inline `items`.
pub const MAX_ITEMS_PER_FILE: usize = 256;
/// Well-known keys that lead a canonical block, in this order.
pub const CANONICAL_HEAD: &[&str] = &["id", "type", "title", "name", "slug", "description", "tags"];
const ITEMS_KEY: &str = "items";
const ID_KEY: &str = "id";
const TYPE_KEY: &str = "type";

/// A parsed frontmatter block: the file-level record and its inline items (each a flat
/// record without `items`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FrontmatterDoc {
    pub fields: Mapping,
    pub items: Vec<Mapping>,
}

impl FrontmatterDoc {
    /// The file-level `id`, if present.
    pub fn id(&self) -> Option<&str> {
        self.fields
            .get(Value::String(ID_KEY.into()))
            .and_then(Value::as_str)
    }
    /// The inline item with `id`, if any.
    pub fn item(&self, id: &str) -> Option<&Mapping> {
        self.items
            .iter()
            .find(|m| m.get(Value::String(ID_KEY.into())).and_then(Value::as_str) == Some(id))
    }
}

/// Supplies fresh entity ids (`e-` + ULID in production; a counter in tests).
pub trait IdSource {
    fn next_id(&mut self) -> String;
}

/// Production id source.
#[derive(Debug, Default, Clone, Copy)]
pub struct UlidIdSource;

impl IdSource for UlidIdSource {
    fn next_id(&mut self) -> String {
        format!("{ENTITY_ID_PREFIX}{}", ulid::Ulid::new())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontmatterError {
    BlockTooLarge {
        bytes: usize,
        max: usize,
    },
    TooManyItems {
        count: usize,
        max: usize,
    },
    /// An inline item carries its own `items`.
    NestingTooDeep,
    /// A YAML alias reference (`*name`) is present.
    AliasRejected,
    /// The block is not a YAML mapping / is malformed.
    Yaml(String),
    /// A record violates the schema (type, enum, ensure, …).
    Schema(String),
    /// An enum field changed along an undeclared transition.
    Transition {
        record: String,
        field: String,
        from: String,
        to: String,
    },
}

impl std::fmt::Display for FrontmatterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BlockTooLarge { bytes, max } => {
                write!(f, "frontmatter block is {bytes} bytes (max {max})")
            }
            Self::TooManyItems { count, max } => {
                write!(f, "frontmatter has {count} items (max {max})")
            }
            Self::NestingTooDeep => write!(f, "inline items cannot carry their own items"),
            Self::AliasRejected => write!(f, "frontmatter contains YAML alias references"),
            Self::Yaml(m) => write!(f, "frontmatter yaml: {m}"),
            Self::Schema(m) => write!(f, "frontmatter schema: {m}"),
            Self::Transition {
                record,
                field,
                from,
                to,
            } => write!(
                f,
                "frontmatter schema: {record}: transition {field}: {from} -> {to} is not declared"
            ),
        }
    }
}

impl std::error::Error for FrontmatterError {}

/// Split `body` into its frontmatter block and the body offset. `Ok(None)` when the file does
/// not start with a `---` line.
pub fn parse_frontmatter(body: &[u8]) -> Result<Option<(FrontmatterDoc, usize)>, FrontmatterError> {
    let Some((block_start, block_end, body_offset)) = locate_block(body) else {
        return Ok(None);
    };
    let block = &body[block_start..block_end];
    if block.len() > MAX_FRONTMATTER_BLOCK_BYTES {
        return Err(FrontmatterError::BlockTooLarge {
            bytes: block.len(),
            max: MAX_FRONTMATTER_BLOCK_BYTES,
        });
    }
    let text = std::str::from_utf8(block)
        .map_err(|e| FrontmatterError::Yaml(format!("not utf-8: {e}")))?;
    if yaml_has_alias_refs(text) {
        return Err(FrontmatterError::AliasRejected);
    }
    if !yaml_nesting_within_bound(text) {
        return Err(FrontmatterError::Yaml("nesting too deep".into()));
    }
    let value: Value = if text.trim().is_empty() {
        Value::Mapping(Mapping::new())
    } else {
        serde_yml::from_str(text).map_err(|e| FrontmatterError::Yaml(e.to_string()))?
    };
    let Value::Mapping(mut fields) = value else {
        return Err(FrontmatterError::Yaml(
            "frontmatter must be a mapping".into(),
        ));
    };
    let mut items = Vec::new();
    if let Some(raw) = fields.remove(Value::String(ITEMS_KEY.into())) {
        let Value::Sequence(seq) = raw else {
            return Err(FrontmatterError::Yaml("`items` must be a sequence".into()));
        };
        if seq.len() > MAX_ITEMS_PER_FILE {
            return Err(FrontmatterError::TooManyItems {
                count: seq.len(),
                max: MAX_ITEMS_PER_FILE,
            });
        }
        for it in seq {
            let Value::Mapping(m) = it else {
                return Err(FrontmatterError::Yaml("each item must be a mapping".into()));
            };
            if m.contains_key(Value::String(ITEMS_KEY.into())) {
                return Err(FrontmatterError::NestingTooDeep);
            }
            items.push(m);
        }
    }
    for k in fields.keys() {
        if !matches!(k, Value::String(_)) {
            return Err(FrontmatterError::Yaml(
                "frontmatter keys must be strings".into(),
            ));
        }
    }
    Ok(Some((FrontmatterDoc { fields, items }, body_offset)))
}

/// `(block_start, block_end, body_offset)` for a leading `---` block, `\n` or `\r\n` line ends.
fn locate_block(body: &[u8]) -> Option<(usize, usize, usize)> {
    let after_open = if body.starts_with(b"---\n") {
        4
    } else if body.starts_with(b"---\r\n") {
        5
    } else {
        return None;
    };
    // Scan line by line for a line that is exactly `---`.
    let mut pos = after_open;
    while pos <= body.len() {
        let line_end = body[pos..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|i| pos + i)
            .unwrap_or(body.len());
        let line = &body[pos..line_end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line == b"---" {
            let body_offset = if line_end < body.len() {
                line_end + 1
            } else {
                body.len()
            };
            return Some((after_open, pos, body_offset));
        }
        if line_end >= body.len() {
            break;
        }
        pos = line_end + 1;
    }
    None
}

// ── canonical serialization ─────────────────────────────────────────────────────────────────

/// Serialize a document in the canonical style (no `---` delimiters).
pub fn canonicalize(doc: &FrontmatterDoc, schema: &MetaSchema) -> String {
    let mut root = order_record(&doc.fields, schema);
    if !doc.items.is_empty() {
        let items: Vec<Value> = doc
            .items
            .iter()
            .map(|m| Value::Mapping(order_record(m, schema)))
            .collect();
        root.insert(Value::String(ITEMS_KEY.into()), Value::Sequence(items));
    }
    let text = serde_yml::to_string(&Value::Mapping(root)).unwrap_or_default();
    let text = text.strip_prefix("---\n").unwrap_or(&text).to_string();
    let text = unquote_timestamps(&text);
    if text.ends_with('\n') {
        text
    } else {
        text + "\n"
    }
}

/// serde_yml single-quotes scalars that YAML 1.1 would read as timestamps
/// (`'2026-09-17T08:00:00Z'`). Our reader treats them as strings either way, and the
/// canonical style keeps datetimes bare, so strip the quotes from scalars that are exactly an
/// RFC 3339 instant or a `YYYY-MM-DD` date.
fn unquote_timestamps(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let body = line.strip_suffix('\n').unwrap_or(line);
        let nl = if line.ends_with('\n') { "\n" } else { "" };
        let rewritten = match body.rsplit_once(": '") {
            Some((head, tail)) if tail.ends_with('\'') => {
                let inner = &tail[..tail.len() - 1];
                if is_bare_timestamp(inner) {
                    Some(format!("{head}: {inner}"))
                } else {
                    None
                }
            }
            _ => match body.trim_start().strip_prefix("- '") {
                Some(tail) if tail.ends_with('\'') => {
                    let inner = &tail[..tail.len() - 1];
                    if is_bare_timestamp(inner) {
                        let indent = &body[..body.len() - body.trim_start().len()];
                        Some(format!("{indent}- {inner}"))
                    } else {
                        None
                    }
                }
                _ => None,
            },
        };
        out.push_str(rewritten.as_deref().unwrap_or(body));
        out.push_str(nl);
    }
    out
}

/// A scalar that is written bare (unquoted) because it is a real date / RFC 3339 timestamp:
/// the shape is checked first (cheap), then the value must actually parse — `2026-13-99` has
/// the shape but is not a date and stays a quoted string.
fn is_bare_timestamp(s: &str) -> bool {
    has_timestamp_shape(s) && crate::schema_v2::parse_datetime(s).is_some()
}

fn has_timestamp_shape(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| {
        r.into_iter()
            .all(|i| b.get(i).map(u8::is_ascii_digit).unwrap_or(false))
    };
    let date_ok = b.len() >= 10
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10);
    if !date_ok {
        return false;
    }
    if b.len() == 10 {
        return true;
    }
    if b.len() < 20
        || b[10] != b'T'
        || !digits(11..13)
        || b[13] != b':'
        || !digits(14..16)
        || b[16] != b':'
        || !digits(17..19)
    {
        return false;
    }
    let rest = &s[19..];
    rest == "Z"
        || (rest.len() == 6
            && (rest.starts_with('+') || rest.starts_with('-'))
            && rest.as_bytes()[3] == b':'
            && rest[1..3].bytes().all(|c| c.is_ascii_digit())
            && rest[4..6].bytes().all(|c| c.is_ascii_digit()))
}

fn order_record(record: &Mapping, schema: &MetaSchema) -> Mapping {
    let mut out = Mapping::new();
    let key = |s: &str| Value::String(s.to_string());
    for k in CANONICAL_HEAD {
        if let Some(v) = record.get(key(k)) {
            out.insert(key(k), v.clone());
        }
    }
    let mut declared: Vec<String> = record
        .keys()
        .filter_map(|k| k.as_str().map(str::to_string))
        .filter(|k| {
            !CANONICAL_HEAD.contains(&k.as_str())
                && k != ITEMS_KEY
                && schema.aspect_field(k).is_some()
        })
        .collect();
    declared.sort();
    for k in declared {
        out.insert(key(&k), record.get(key(&k)).cloned().unwrap_or(Value::Null));
    }
    let mut rest: Vec<String> = record
        .keys()
        .filter_map(|k| k.as_str().map(str::to_string))
        .filter(|k| {
            !CANONICAL_HEAD.contains(&k.as_str())
                && k != ITEMS_KEY
                && schema.aspect_field(k).is_none()
        })
        .collect();
    rest.sort();
    for k in rest {
        out.insert(key(&k), record.get(key(&k)).cloned().unwrap_or(Value::Null));
    }
    out
}

// ── normalize ───────────────────────────────────────────────────────────────────────────────

/// Validate + assign ids + recompute invariants, returning the whole file with a canonical
/// block and the original body bytes. A file without frontmatter is returned unchanged.
/// `previous` is the on-disk document before this write (transitions are checked against it).
pub fn normalize(
    body: &[u8],
    previous: Option<&FrontmatterDoc>,
    schema: &MetaSchema,
    ids: &mut dyn IdSource,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, FrontmatterError> {
    normalize_with_preferred_id(body, previous, None, schema, ids, now)
}

/// [`normalize`] with an optional preferred file-level `id` (from an existing `.meta.yaml`
/// entry so adding frontmatter to an already-indexed `.md` file preserves its single entity id).
pub fn normalize_with_preferred_id(
    body: &[u8],
    previous: Option<&FrontmatterDoc>,
    preferred_id: Option<&str>,
    schema: &MetaSchema,
    ids: &mut dyn IdSource,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, FrontmatterError> {
    let Some((mut doc, body_offset)) = parse_frontmatter(body)? else {
        return Ok(body.to_vec());
    };
    let id_key = Value::String(ID_KEY.into());
    if !doc.fields.contains_key(&id_key) {
        if let Some(pid) = preferred_id.filter(|s| is_valid_entity_id_str(s)) {
            doc.fields.insert(id_key, Value::String(pid.to_string()));
        }
    }
    normalize_doc(&mut doc, previous, schema, ids, now)?;
    let mut out = Vec::with_capacity(body.len() + 64);
    out.extend_from_slice(b"---\n");
    out.extend_from_slice(canonicalize(&doc, schema).as_bytes());
    out.extend_from_slice(b"---\n");
    out.extend_from_slice(&body[body_offset..]);
    Ok(out)
}

/// Populate missing single-track core metadata fields (`type`, `name`, `slug`, `description`,
/// `tags`, `lifecycle`) on a file-level frontmatter mapping so `.md` frontmatter, `.meta.yaml`,
/// and `EntityIndex` always carry the complete progressive-loading vocabulary.
pub fn backfill_file_core_fields(
    fields: &mut Mapping,
    file_name: &str,
    markdown_body: &[u8],
    existing_meta: Option<&crate::meta_maintainer::EntryMetaValues>,
    schema: &MetaSchema,
) {
    let key = |s: &str| Value::String(s.to_string());
    let has_non_empty_str = |m: &Mapping, k: &str| -> bool {
        m.get(key(k))
            .and_then(Value::as_str)
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    };
    let title_fallback = fields
        .get(key("title"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\n') && !s.contains('\r'))
        .map(str::to_string);

    if !has_non_empty_str(fields, "type") {
        let ty = existing_meta
            .map(|e| e.r#type.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| "document".to_string());
        fields.insert(key("type"), Value::String(ty));
    }

    if !has_non_empty_str(fields, "name") {
        let name = title_fallback
            .clone()
            .or_else(|| {
                existing_meta
                    .map(|e| e.name.trim())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| schema.auto_generate("name", file_name, markdown_body))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| file_name.to_string());
        fields.insert(key("name"), Value::String(name));
    }

    if !has_non_empty_str(fields, "slug") {
        let slug = existing_meta
            .map(|e| e.slug.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| schema.auto_generate("slug", file_name, markdown_body))
            .unwrap_or_default();
        fields.insert(key("slug"), Value::String(slug));
    }

    if !has_non_empty_str(fields, "description") {
        let extracted = schema
            .auto_generate("description", file_name, markdown_body)
            .filter(|s| !s.trim().is_empty());
        let description = extracted
            .or(title_fallback)
            .or_else(|| {
                existing_meta
                    .map(|e| e.description.trim())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| format!("[pending] {file_name}"));
        fields.insert(key("description"), Value::String(description));
    }

    if !fields.contains_key(key("tags")) {
        if let Some(tags) = existing_meta.map(|e| &e.tags).filter(|t| !t.is_empty()) {
            fields.insert(
                key("tags"),
                Value::Sequence(tags.iter().cloned().map(Value::String).collect()),
            );
        }
    }

    if !fields.contains_key(key("lifecycle")) {
        let lifecycle = existing_meta
            .and_then(|e| e.lifecycle.as_deref())
            .filter(|s| matches!(*s, "draft" | "active" | "archived"))
            .map(str::to_string)
            .or_else(|| {
                schema
                    .optional
                    .get("lifecycle")
                    .and_then(|spec| spec.default.as_ref())
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "active".to_string());
        fields.insert(key("lifecycle"), Value::String(lifecycle));
    }
}

/// Ensure a Markdown write carries a canonical `--- ... ---` YAML frontmatter block:
/// - If `body` lacks a leading `--- ... ---` block, synthesizes one before `body`.
/// - If `body` already carries `--- ... ---`, backfills any missing core single-track fields
///   (`id`, `type`, `name`, `slug`, `description`, `lifecycle`), validates against `schema`,
///   and emits canonical YAML while preserving the Markdown body bytes after `---` untouched.
pub fn ensure_markdown_frontmatter(
    file_name: &str,
    body: &[u8],
    previous: Option<&FrontmatterDoc>,
    existing_meta: Option<&crate::meta_maintainer::EntryMetaValues>,
    schema: &MetaSchema,
    ids: &mut dyn IdSource,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, FrontmatterError> {
    let (mut doc, body_offset) = parse_frontmatter(body)?.unwrap_or_default();
    let id_key = Value::String(ID_KEY.into());
    if !doc.fields.contains_key(&id_key) {
        let inherited = previous
            .and_then(|p| p.id())
            .or_else(|| existing_meta.and_then(|e| e.id.as_deref()))
            .filter(|s| is_valid_entity_id_str(s));
        if let Some(pid) = inherited {
            doc.fields.insert(id_key, Value::String(pid.to_string()));
        }
    }
    backfill_file_core_fields(
        &mut doc.fields,
        file_name,
        &body[body_offset..],
        existing_meta,
        schema,
    );
    normalize_doc(&mut doc, previous, schema, ids, now)?;
    let mut out = Vec::with_capacity(body.len() + 128);
    out.extend_from_slice(b"---\n");
    out.extend_from_slice(canonicalize(&doc, schema).as_bytes());
    out.extend_from_slice(b"---\n");
    out.extend_from_slice(&body[body_offset..]);
    Ok(out)
}

/// Normalize an externally imported, contractor-delivered, or legacy Vault Markdown file into
/// canonical single-track `--- ... ---` YAML frontmatter without ever rejecting or dropping
/// foreign Obsidian/Hugo/Jekyll frontmatter fields or files that happen to start with a Markdown
/// `---` horizontal rule.
pub fn normalize_imported_markdown_frontmatter(
    file_name: &str,
    body: &[u8],
    previous: Option<&FrontmatterDoc>,
    existing_meta: Option<&crate::meta_maintainer::EntryMetaValues>,
    schema: &MetaSchema,
    ids: &mut dyn IdSource,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, FrontmatterError> {
    if let Ok(ok) =
        ensure_markdown_frontmatter(file_name, body, previous, existing_meta, schema, ids, now)
    {
        return Ok(ok);
    }
    let key = |s: &str| Value::String(s.to_string());
    match parse_frontmatter(body) {
        Ok(Some((mut doc, body_offset))) => {
            let id_key = key(ID_KEY);
            let bad_id = doc
                .fields
                .get(&id_key)
                .map(|v| !v.as_str().is_some_and(is_valid_entity_id_str))
                .unwrap_or(false);
            if bad_id {
                if let Some(old_id) = doc.fields.remove(&id_key) {
                    let ext_key = key("external_id");
                    if !doc.fields.contains_key(&ext_key) {
                        doc.fields.insert(ext_key, old_id);
                    }
                }
            }
            if !doc.fields.contains_key(&id_key) {
                let inherited = previous
                    .and_then(|p| p.id())
                    .or_else(|| existing_meta.and_then(|e| e.id.as_deref()))
                    .filter(|s| is_valid_entity_id_str(s));
                if let Some(pid) = inherited {
                    doc.fields
                        .insert(id_key.clone(), Value::String(pid.to_string()));
                }
            }
            let tags_key = key("tags");
            if let Some(Value::String(raw_tags)) = doc.fields.get(&tags_key).cloned() {
                let split: Vec<Value> = if raw_tags.contains(',') {
                    raw_tags
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| Value::String(s.to_string()))
                        .collect()
                } else {
                    raw_tags
                        .split_whitespace()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| Value::String(s.to_string()))
                        .collect()
                };
                doc.fields.insert(tags_key, Value::Sequence(split));
            }
            let present_keys: Vec<String> = doc
                .fields
                .keys()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect();
            for name in present_keys {
                if name == ID_KEY || name == ITEMS_KEY {
                    continue;
                }
                if let Some(spec) = schema.record_field(&name) {
                    let mismatch = doc
                        .fields
                        .get(key(&name))
                        .is_some_and(|v| !value_matches(&spec.field_type, v));
                    if mismatch {
                        if let Some(old_val) = doc.fields.remove(key(&name)) {
                            let backup_key = key(&format!("imported_{name}"));
                            if !doc.fields.contains_key(&backup_key) {
                                doc.fields.insert(backup_key, old_val);
                            }
                        }
                    }
                } else if schema.aspects.contains_key(&name) {
                    if let Some(old_val) = doc.fields.remove(key(&name)) {
                        let backup_key = key(&format!("imported_{name}"));
                        if !doc.fields.contains_key(&backup_key) {
                            doc.fields.insert(backup_key, old_val);
                        }
                    }
                }
            }
            backfill_file_core_fields(
                &mut doc.fields,
                file_name,
                &body[body_offset..],
                existing_meta,
                schema,
            );
            if normalize_doc(&mut doc, None, schema, ids, now).is_err() {
                if !doc.items.is_empty() {
                    let old_items: Vec<Value> = doc.items.drain(..).map(Value::Mapping).collect();
                    let backup_items = key("imported_items");
                    if !doc.fields.contains_key(&backup_items) {
                        doc.fields.insert(backup_items, Value::Sequence(old_items));
                    }
                }
                if normalize_doc(&mut doc, None, schema, ids, now).is_err() {
                    let mut clean = FrontmatterDoc::default();
                    for (k, v) in &doc.fields {
                        if let Some(name) = k.as_str() {
                            if schema.record_field(name).is_none()
                                && !schema.aspects.contains_key(name)
                            {
                                clean.fields.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    if let Some(pid) = previous
                        .and_then(|p| p.id())
                        .or_else(|| existing_meta.and_then(|e| e.id.as_deref()))
                        .filter(|s| is_valid_entity_id_str(s))
                    {
                        clean.fields.insert(id_key, Value::String(pid.to_string()));
                    }
                    backfill_file_core_fields(
                        &mut clean.fields,
                        file_name,
                        &body[body_offset..],
                        existing_meta,
                        schema,
                    );
                    normalize_doc(&mut clean, None, schema, ids, now)?;
                    doc = clean;
                }
            }
            let mut out = Vec::with_capacity(body.len() + 160);
            out.extend_from_slice(b"---\n");
            out.extend_from_slice(canonicalize(&doc, schema).as_bytes());
            out.extend_from_slice(b"---\n");
            out.extend_from_slice(&body[body_offset..]);
            Ok(out)
        }
        Ok(None) | Err(_) => {
            // Either no leading `---`, or the file starts with a Markdown `---` thematic break
            // followed by non-YAML prose. Prepend a clean frontmatter block before the untouched
            // original prose.
            let mut doc = FrontmatterDoc::default();
            if let Some(pid) = previous
                .and_then(|p| p.id())
                .or_else(|| existing_meta.and_then(|e| e.id.as_deref()))
                .filter(|s| is_valid_entity_id_str(s))
            {
                doc.fields
                    .insert(key(ID_KEY), Value::String(pid.to_string()));
            }
            backfill_file_core_fields(&mut doc.fields, file_name, body, existing_meta, schema);
            normalize_doc(&mut doc, None, schema, ids, now)?;
            let mut out = Vec::with_capacity(body.len() + 160);
            out.extend_from_slice(b"---\n");
            out.extend_from_slice(canonicalize(&doc, schema).as_bytes());
            out.extend_from_slice(b"---\n");
            if body.starts_with(b"---") {
                out.push(b'\n');
            }
            out.extend_from_slice(body);
            Ok(out)
        }
    }
}

/// Update `description` inside an existing Markdown file's `--- ... ---` frontmatter if and only
/// if the current `description` is missing, blank, or `[pending] ...`. Preserves all other fields,
/// inline `items`, and the Markdown body byte-for-byte.
pub fn update_markdown_frontmatter_description(
    body: &[u8],
    new_description: &str,
    schema: &MetaSchema,
) -> Option<Vec<u8>> {
    let clean_desc = new_description.trim();
    if clean_desc.is_empty() {
        return None;
    }
    let (mut doc, body_offset) = parse_frontmatter(body).ok().flatten()?;
    let desc_key = Value::String("description".to_string());
    let should_replace = match doc.fields.get(&desc_key).and_then(Value::as_str) {
        None => true,
        Some(cur) => cur.trim().is_empty() || cur.starts_with("[pending] "),
    };
    if !should_replace {
        return None;
    }
    doc.fields
        .insert(desc_key, Value::String(clean_desc.to_string()));
    let mut out = Vec::with_capacity(body.len() + clean_desc.len() + 32);
    out.extend_from_slice(b"---\n");
    out.extend_from_slice(canonicalize(&doc, schema).as_bytes());
    out.extend_from_slice(b"---\n");
    out.extend_from_slice(&body[body_offset..]);
    Some(out)
}

/// True when `id` conforms to the `e-` prefixed entity id format.
pub fn is_valid_entity_id_str(id: &str) -> bool {
    id.starts_with(ENTITY_ID_PREFIX)
        && id.len() > ENTITY_ID_PREFIX.len()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Aggregated status breakdown across inline `items:` of a Markdown document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InlineStatusRollup {
    pub derived: &'static str,
    pub total: usize,
    pub todo: usize,
    pub doing: usize,
    pub done: usize,
    pub cancelled: usize,
}

/// Compute the deterministic parent `status` and status breakdown from `items` when `schema`
/// declares a `status` enum containing `todo`, `doing`, `done`, and `cancelled`, and at least
/// one inline item carries one of those status values.
pub fn derive_parent_status_rollup(
    items: &[Mapping],
    schema: &MetaSchema,
) -> Option<InlineStatusRollup> {
    let supports_agenda_status = match schema.record_field("status").map(|s| &s.field_type) {
        Some(FieldType::EnumString(variants)) => ["todo", "doing", "done", "cancelled"]
            .iter()
            .all(|req| variants.iter().any(|v| v == req)),
        _ => false,
    };
    if !supports_agenda_status {
        return None;
    }
    let status_key = Value::String("status".into());
    let mut todo = 0usize;
    let mut doing = 0usize;
    let mut done = 0usize;
    let mut cancelled = 0usize;
    for item in items {
        match item.get(&status_key).and_then(Value::as_str) {
            Some("todo") => todo += 1,
            Some("doing") => doing += 1,
            Some("done") => done += 1,
            Some("cancelled") => cancelled += 1,
            _ => {}
        }
    }
    let total = todo + doing + done + cancelled;
    if total == 0 {
        return None;
    }
    let derived = if todo == 0 && doing == 0 && done == 0 {
        "cancelled"
    } else if todo == 0 && doing == 0 && done > 0 {
        "done"
    } else if doing > 0 || (done > 0 && todo > 0) {
        "doing"
    } else {
        "todo"
    };
    Some(InlineStatusRollup {
        derived,
        total,
        todo,
        doing,
        done,
        cancelled,
    })
}

/// The in-place half of [`normalize`]: ids, validation, transitions, derive, ensure on `doc`.
pub fn normalize_doc(
    doc: &mut FrontmatterDoc,
    previous: Option<&FrontmatterDoc>,
    schema: &MetaSchema,
    ids: &mut dyn IdSource,
    now: DateTime<Utc>,
) -> Result<(), FrontmatterError> {
    let id_key = Value::String(ID_KEY.into());
    if !doc.fields.contains_key(&id_key) {
        doc.fields
            .insert(id_key.clone(), Value::String(ids.next_id()));
    }
    check_id(&doc.fields, "file")?;

    let mut seen_ids: Vec<String> = Vec::new();
    if let Some(id) = doc.id() {
        seen_ids.push(id.to_string());
    }
    for (i, item) in doc.items.iter_mut().enumerate() {
        if !item.contains_key(&id_key) {
            item.insert(id_key.clone(), Value::String(ids.next_id()));
        }
        let label = format!("items[{i}]");
        check_id(item, &label)?;
        let id = item
            .get(&id_key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if seen_ids.contains(&id) {
            return Err(FrontmatterError::Schema(format!(
                "{label}: duplicate id {id}"
            )));
        }
        seen_ids.push(id.clone());
        let prev_item = previous.and_then(|p| p.item(&id));
        validate_record(item, prev_item, schema, now, &label)?;
        if !item.contains_key(Value::String(TYPE_KEY.into())) {
            // Every record carries a `type`; an inline item written without one (by hand or by
            // an agent) is typed after the first aspect it has, else as a plain `item`.
            let default_type = schema
                .aspects_of(item)
                .into_iter()
                .next()
                .unwrap_or_else(|| "item".to_string());
            item.insert(Value::String(TYPE_KEY.into()), Value::String(default_type));
        }
    }

    let status_key = Value::String("status".into());
    let mut adjusted_prev_file: Option<Mapping> = None;
    if let Some(rollup) = derive_parent_status_rollup(&doc.items, schema) {
        let cur_status = doc
            .fields
            .get(&status_key)
            .and_then(Value::as_str)
            .map(str::to_string);
        let prev_status = previous
            .and_then(|p| p.fields.get(&status_key))
            .and_then(Value::as_str)
            .map(str::to_string);
        if previous.is_some()
            && cur_status != prev_status
            && cur_status.as_deref() != Some(rollup.derived)
        {
            return Err(FrontmatterError::Schema(format!(
                "file: status cannot be set to {:?} while inline items derive status {:?} ({} done, {} doing, {} todo, {} cancelled); update the individual inline items instead",
                cur_status.as_deref().unwrap_or("<unset>"),
                rollup.derived,
                rollup.done,
                rollup.doing,
                rollup.todo,
                rollup.cancelled,
            )));
        }
        if cur_status.is_some() {
            doc.fields.insert(
                status_key.clone(),
                Value::String(rollup.derived.to_string()),
            );
            if let Some(prev) = previous {
                let mut cloned = prev.fields.clone();
                if cloned.contains_key(&status_key) {
                    cloned.insert(status_key, Value::String(rollup.derived.to_string()));
                }
                adjusted_prev_file = Some(cloned);
            }
        }
    }
    let prev_file = adjusted_prev_file
        .as_ref()
        .or_else(|| previous.map(|p| &p.fields));
    validate_record(&mut doc.fields, prev_file, schema, now, "file")?;
    Ok(())
}

fn check_id(record: &Mapping, label: &str) -> Result<(), FrontmatterError> {
    let id = record
        .get(Value::String(ID_KEY.into()))
        .and_then(Value::as_str)
        .ok_or_else(|| FrontmatterError::Schema(format!("{label}: `id` must be a string")))?;
    if !id.starts_with(ENTITY_ID_PREFIX)
        || id.len() <= ENTITY_ID_PREFIX.len()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(FrontmatterError::Schema(format!(
            "{label}: malformed id {id:?}"
        )));
    }
    Ok(())
}

/// Type / enum validation, transitions, derive and ensure for ONE record.
pub fn validate_record(
    record: &mut Mapping,
    previous: Option<&Mapping>,
    schema: &MetaSchema,
    now: DateTime<Utc>,
    label: &str,
) -> Result<(), FrontmatterError> {
    let key = |s: &str| Value::String(s.to_string());
    // 0. requires rules: a record that carries a field with `requires` also carries the field
    //    it names; one left out gets the declared value (validated below like any other).
    let mut required_fills: Vec<(String, Value)> = Vec::new();
    for aspect in schema.aspects.values() {
        for (fname, spec) in &aspect.fields {
            let Some(rule) = &spec.requires else { continue };
            if record.contains_key(key(fname))
                && !record.contains_key(key(&rule.field))
                && !required_fills.iter().any(|(f, _)| f == &rule.field)
            {
                required_fills.push((rule.field.clone(), rule.value.clone()));
            }
        }
    }
    for (field, value) in required_fills {
        record.insert(key(&field), value);
    }
    // 1. types + enums + transitions on present fields.
    let present: Vec<String> = record
        .keys()
        .filter_map(|k| k.as_str().map(str::to_string))
        .collect();
    for name in &present {
        if name == ITEMS_KEY {
            continue;
        }
        let Some(spec) = schema.record_field(name) else {
            if schema.aspects.contains_key(name) {
                return Err(FrontmatterError::Schema(format!(
                    "{label}: `{name}` is an aspect name, not a frontmatter field; to store multiple inline records in one Markdown file, use top-level `items: [{{ title: \"...\", status: \"todo\" }}]` (or call `data.create` with `parent`)"
                )));
            }
            continue; // undeclared keys are free-form
        };
        let v = record.get(key(name)).expect("present");
        if !value_matches(&spec.field_type, v) {
            return Err(FrontmatterError::Schema(format!(
                "{label}: field {name} does not match its declared type {}",
                describe_type(&spec.field_type)
            )));
        }
        if let (Some(transitions), Some(prev)) = (&spec.transitions, previous) {
            if let Some(Value::String(from)) = prev.get(key(name)) {
                let to = v.as_str().unwrap_or_default();
                if from != to {
                    let allowed = transitions
                        .get(from)
                        .map(|t| t.contains(&to.to_string()))
                        .unwrap_or(false);
                    if !allowed {
                        return Err(FrontmatterError::Transition {
                            record: label.to_string(),
                            field: name.clone(),
                            from: from.clone(),
                            to: to.to_string(),
                        });
                    }
                }
            }
        }
    }
    // 2. derive rules of every aspect field.
    let mut derived: Vec<(String, Option<Value>)> = Vec::new();
    for aspect in schema.aspects.values() {
        for (fname, spec) in &aspect.fields {
            let Some(rule) = &spec.derive else { continue };
            let matches = rule.when.iter().all(|(k, v)| record.get(key(k)) == Some(v));
            if matches {
                if !record.contains_key(key(fname)) {
                    let v = eval_expr(&rule.value, now, record, &BTreeMap::new()).map_err(|m| {
                        FrontmatterError::Schema(format!("{label}: derive {fname}: {m}"))
                    })?;
                    derived.push((fname.clone(), Some(v)));
                }
            } else if rule.else_ == DeriveElse::Unset && record.contains_key(key(fname)) {
                derived.push((fname.clone(), None));
            }
        }
    }
    for (fname, v) in derived {
        match v {
            Some(v) => {
                record.insert(key(&fname), v);
            }
            None => {
                record.remove(key(&fname));
            }
        }
    }
    // 3. ensure rules.
    for aspect in schema.aspects.values() {
        for (fname, spec) in &aspect.fields {
            let Some(rule) = &spec.ensure else { continue };
            let (Some(a), Some(b)) = (record.get(key(fname)), record.get(key(&rule.field))) else {
                continue;
            };
            let ok = match spec.field_type {
                FieldType::DateTime => match (
                    a.as_str().and_then(parse_datetime),
                    b.as_str().and_then(parse_datetime),
                ) {
                    (Some(x), Some(y)) => rule.op.holds(&x, &y),
                    _ => false,
                },
                FieldType::Integer => match (a.as_i64(), b.as_i64()) {
                    (Some(x), Some(y)) => rule.op.holds(&x, &y),
                    _ => false,
                },
                _ => true,
            };
            if !ok {
                return Err(FrontmatterError::Schema(format!(
                    "{label}: ensure {fname} {} {} does not hold",
                    cmp_word(rule.op),
                    rule.field
                )));
            }
        }
    }
    Ok(())
}

fn cmp_word(c: Cmp) -> &'static str {
    match c {
        Cmp::Gt => ">",
        Cmp::Gte => ">=",
        Cmp::Lt => "<",
        Cmp::Lte => "<=",
    }
}

/// Does a YAML value satisfy a field type?
pub fn value_matches(t: &FieldType, v: &Value) -> bool {
    match t {
        FieldType::String => v.is_string(),
        FieldType::Integer => v.as_i64().is_some() || v.as_u64().is_some(),
        FieldType::Boolean => v.is_bool(),
        FieldType::DateTime => v.as_str().and_then(parse_datetime).is_some(),
        FieldType::Duration => v.as_str().and_then(parse_duration).is_some(),
        FieldType::ListString => {
            matches!(v, Value::Sequence(items) if items.iter().all(Value::is_string))
        }
        FieldType::ListDateTime => {
            matches!(v, Value::Sequence(items) if items.iter().all(|i| i.as_str().and_then(parse_datetime).is_some()))
        }
        FieldType::EnumString(variants) => v
            .as_str()
            .map(|s| variants.iter().any(|x| x == s))
            .unwrap_or(false),
    }
}

fn describe_type(t: &FieldType) -> String {
    match t {
        FieldType::EnumString(v) => format!("enum {v:?}"),
        other => format!("{other:?}").to_lowercase(),
    }
}

/// Canonical `now` text used by derived timestamps.
pub fn now_text(now: DateTime<Utc>) -> String {
    format_datetime(now)
}

/// Look up a declared field's spec for callers outside this module.
pub fn field_spec<'a>(schema: &'a MetaSchema, name: &str) -> Option<&'a FieldSpec> {
    schema.record_field(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locate_handles_crlf_and_eof() {
        assert_eq!(locate_block(b"---\na: 1\n---\nbody"), Some((4, 9, 13)));
        assert_eq!(
            locate_block(b"---\r\na: 1\r\n---\r\nbody"),
            Some((5, 11, 16))
        );
        assert_eq!(locate_block(b"---\na: 1\n---"), Some((4, 9, 12)));
        assert_eq!(locate_block(b"# no\n"), None);
        assert_eq!(locate_block(b"---\nunterminated\n"), None);
    }

    #[test]
    fn timestamps_are_written_bare() {
        let text = "due: '2026-09-20T18:00:00+08:00'\nwhen: '2026-09-20'\nexdates:\n- '2026-10-05T02:00:00Z'\nnote: '2026-13-99'\ntitle: 'not: a date'\n";
        let out = unquote_timestamps(text);
        assert_eq!(
            out,
            "due: 2026-09-20T18:00:00+08:00\nwhen: 2026-09-20\nexdates:\n- 2026-10-05T02:00:00Z\nnote: '2026-13-99'\ntitle: 'not: a date'\n"
        );
        assert!(is_bare_timestamp("2026-09-17T08:00:00Z"));
        assert!(!is_bare_timestamp("2026-09-17T08:00:00"));
        assert!(!is_bare_timestamp("20260917"));
    }

    #[test]
    fn parse_rejects_bad_shapes() {
        assert!(matches!(
            parse_frontmatter(b"---\n- a\n- b\n---\n").unwrap_err(),
            FrontmatterError::Yaml(_)
        ));
        assert!(matches!(
            parse_frontmatter(b"---\nitems: 3\n---\n").unwrap_err(),
            FrontmatterError::Yaml(_)
        ));
        let (doc, off) = parse_frontmatter(b"---\n---\nx").unwrap().unwrap();
        assert!(doc.fields.is_empty());
        assert_eq!(off, 8);
    }

    #[test]
    fn reject_aspect_name_as_frontmatter_field_but_recover_on_import() {
        let ext_yaml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../packs/agenda/meta-schema-extensions/agenda.yaml"
        ));
        let loader = crate::meta_schema::MetaSchemaLoader::from_yaml(
            std::path::PathBuf::from("/nonexistent/meta-schema.yaml"),
            ext_yaml,
        )
        .unwrap();
        let schema = loader.current();

        let raw = b"---\ntitle: Compute use\nstatus: todo\nagenda:\n  - Gemini's Mac file provider\n  - ChatGPT's Skydive\n---\n# Compute use\n";
        let mut ids = crate::frontmatter::UlidIdSource;
        let now = chrono::Utc::now();

        let err =
            ensure_markdown_frontmatter("compute-use.md", raw, None, None, &schema, &mut ids, now)
                .expect_err("aspect name used as field key must fail closed with guidance");
        let msg = err.to_string();
        assert!(
            msg.contains("`agenda` is an aspect name") && msg.contains("items:"),
            "unexpected error message: {msg}"
        );

        let imported = normalize_imported_markdown_frontmatter(
            "compute-use.md",
            raw,
            None,
            None,
            &schema,
            &mut ids,
            now,
        )
        .expect("external import must preserve colliding aspect key under imported_agenda");
        let imported_str = String::from_utf8(imported).unwrap();
        assert!(
            imported_str.contains("imported_agenda:") && !imported_str.contains("\nagenda:\n"),
            "unexpected imported frontmatter:\n{imported_str}"
        );
    }

    #[test]
    fn parent_file_status_rolls_up_from_inline_items_and_blocks_conflicts() {
        let ext_yaml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../packs/agenda/meta-schema-extensions/agenda.yaml"
        ));
        let loader = crate::meta_schema::MetaSchemaLoader::from_yaml(
            std::path::PathBuf::from("/nonexistent/meta-schema.yaml"),
            ext_yaml,
        )
        .unwrap();
        let schema = loader.current();
        let mut ids = crate::frontmatter::UlidIdSource;
        let now = chrono::Utc::now();

        // 1. One doing + one todo -> parent automatically upgrades from `todo` to `doing`.
        let step1 = normalize(
            b"---\nid: e-parent01\ntitle: Compute use\nstatus: todo\nitems:\n  - id: e-item01\n    title: A\n    status: doing\n  - id: e-item02\n    title: B\n    status: todo\n---\n",
            None,
            &schema,
            &mut ids,
            now,
        )
        .unwrap();
        let (doc1, _) = parse_frontmatter(&step1).unwrap().unwrap();
        assert_eq!(
            doc1.fields
                .get(Value::String("status".into()))
                .and_then(Value::as_str),
            Some("doing")
        );

        // 2. Trying to force parent status to `done` while item B is `todo` fails closed.
        let bad = b"---\nid: e-parent01\ntitle: Compute use\nstatus: done\nitems:\n  - id: e-item01\n    title: A\n    status: doing\n  - id: e-item02\n    title: B\n    status: todo\n---\n";
        let err = normalize(bad, Some(&doc1), &schema, &mut ids, now).unwrap_err();
        assert!(
            err.to_string().contains("inline items derive status"),
            "{err}"
        );

        // 3. Completing both items rolls parent up to `done` and derives `completed_at`.
        let step2 = normalize(
            b"---\nid: e-parent01\ntitle: Compute use\nstatus: doing\nitems:\n  - id: e-item01\n    title: A\n    status: done\n  - id: e-item02\n    title: B\n    status: done\n---\n",
            Some(&doc1),
            &schema,
            &mut ids,
            now,
        )
        .unwrap();
        let (doc2, _) = parse_frontmatter(&step2).unwrap().unwrap();
        assert_eq!(
            doc2.fields
                .get(Value::String("status".into()))
                .and_then(Value::as_str),
            Some("done")
        );
        assert!(doc2
            .fields
            .contains_key(Value::String("completed_at".into())));

        // 4. Adding a new `todo` item to a `done` parent automatically reopens parent to `doing`
        //    and unsets `completed_at` without tripping manual `done -> doing` transition checks.
        let step3 = normalize(
            b"---\nid: e-parent01\ntitle: Compute use\nstatus: done\ncompleted_at: 2026-12-22T00:00:00Z\nitems:\n  - id: e-item01\n    title: A\n    status: done\n  - id: e-item02\n    title: B\n    status: done\n  - id: e-item03\n    title: C\n    status: todo\n---\n",
            Some(&doc2),
            &schema,
            &mut ids,
            now,
        )
        .unwrap();
        let (doc3, _) = parse_frontmatter(&step3).unwrap().unwrap();
        assert_eq!(
            doc3.fields
                .get(Value::String("status".into()))
                .and_then(Value::as_str),
            Some("doing")
        );
        assert!(!doc3
            .fields
            .contains_key(Value::String("completed_at".into())));
    }
}
