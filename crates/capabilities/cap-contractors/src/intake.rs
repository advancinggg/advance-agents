//! CONTRACT-254 — External input copy (`D4`), post-exit `outbox/` staging (`D8 step 4`), and
//! descriptor-verified (`O_NOFOLLOW`, `nlink == 1`, SHA-256, `0644` no-exec, `com.apple.quarantine`)
//! Vault deliverable import (`D8 step 5`).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use advance_shared_types::security_validator::{LeakDetector, ScanContext, ScanResult};
use cap_sandbox::validate_root_disjoint_from_homes;
use sha2::{Digest, Sha256};

use crate::model::{DeliverableImportReceipt, InputFilePreview, StagedDeliverableFile};

const MAX_TEXT_SCAN_BYTES: u64 = 512 * 1024;
const MAX_OUTBOX_FILES: usize = 256;
const MAX_OUTBOX_DEPTH: usize = 12;
const MAX_SINGLE_OUTBOX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_OUTBOX_BYTES: u64 = 128 * 1024 * 1024;

/// Validate and preview requested external input paths before queuing a commission (`D4`, `D8`).
/// Refuses any path that overlaps an Along home, lies outside `approved_input_roots`, is a symlink,
/// or is a regular file with `nlink > 1` (`O17`). Scans UTF-8 text files ≤ 512 KiB via `leak`.
pub fn validate_and_scan_inputs(
    requested_inputs: &[PathBuf],
    approved_input_roots: &[PathBuf],
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    leak: &dyn LeakDetector,
) -> Result<Vec<InputFilePreview>, String> {
    if requested_inputs.is_empty() {
        return Ok(Vec::new());
    }
    let canon_roots: Vec<PathBuf> = approved_input_roots
        .iter()
        .filter_map(|r| r.canonicalize().ok())
        .collect();

    let mut previews = Vec::new();
    for input in requested_inputs {
        let meta = fs::symlink_metadata(input)
            .map_err(|e| format!("input {} unreadable: {e}", input.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "input_symlink_refused: {} is a symbolic link",
                input.display()
            ));
        }
        let canon = validate_root_disjoint_from_homes("input", input, along_homes, real_user_home)
            .map_err(|e| e.to_string())?;
        if !canon_roots.iter().any(|root| canon.starts_with(root)) {
            return Err(format!(
                "input_not_in_approved_roots: {} is outside Settings approved input folders",
                canon.display()
            ));
        }
        collect_input_previews(&canon, leak, &mut previews, 0)?;
    }
    Ok(previews)
}

fn collect_input_previews(
    path: &Path,
    leak: &dyn LeakDetector,
    out: &mut Vec<InputFilePreview>,
    depth: usize,
) -> Result<(), String> {
    if depth > 16 || out.len() >= 256 {
        return Err("input_limit_exceeded: too many input files or nesting too deep".into());
    }
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            collect_input_previews(&entry.path(), leak, out, depth + 1)?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Err(format!("input_non_regular_refused: {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(format!(
                "input_multi_hardlink_refused: {} has {} names (O17)",
                path.display(),
                meta.nlink()
            ));
        }
    }
    let size = meta.len();
    let mut scanned = false;
    if size <= MAX_TEXT_SCAN_BYTES {
        if let Ok(bytes) = fs::read(path) {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                scanned = true;
                if matches!(
                    leak.scan(text, ScanContext::HttpOutbound),
                    ScanResult::Blocked { .. } | ScanResult::Redacted { .. }
                ) {
                    return Err(format!(
                        "egress_leak_blocked: input file {} contains secret material",
                        path.display()
                    ));
                }
            }
        }
    }
    out.push(InputFilePreview {
        path: path.to_string_lossy().into_owned(),
        size_bytes: size,
        scanned_as_text: scanned,
    });
    Ok(())
}

/// Copy validated external inputs into `<workspace>/inputs/` as fresh regular files (`0644`, no
/// symlinks, no xattrs copied, `D4`).
pub fn copy_inputs_into_workspace(
    requested_inputs: &[PathBuf],
    workspace: &Path,
) -> Result<(), String> {
    if requested_inputs.is_empty() {
        return Ok(());
    }
    let dest_root = workspace.join("inputs");
    fs::create_dir_all(&dest_root).map_err(|e| e.to_string())?;
    for src in requested_inputs {
        let Some(name) = src.file_name() else {
            continue;
        };
        copy_clean_tree(src, &dest_root.join(name), 0)?;
    }
    Ok(())
}

fn copy_clean_tree(src: &Path, dst: &Path, depth: usize) -> Result<(), String> {
    if depth > 16 {
        return Ok(());
    }
    let meta = fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            copy_clean_tree(&entry.path(), &dst.join(entry.file_name()), depth + 1)?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(format!("multi-hardlink refused: {}", src.display()));
        }
    }
    let mut in_f = open_regular_nofollow_ro(src)?;
    let mut out_f = create_regular_nofollow_0644(dst, 0o644)?;
    std::io::copy(&mut in_f, &mut out_f).map_err(|e| e.to_string())?;
    out_f.flush().map_err(|e| e.to_string())
}

/// Stage regular files (including nested subdirectories such as `css/styles.css` or
/// `assets/images/logo.svg`) from `<workspace>/outbox/` into `<staging_dir>` AFTER all job
/// processes have exited (`D8 step 4`, `W6`). Refuses symlinks, hard links (`nlink > 1`), FIFOs,
/// devices, hidden/dot files & folders (silently ignoring `.DS_Store`), invalid names, and
/// oversized files.
pub fn stage_outbox_deliverables(
    workspace: &Path,
    staging_dir: &Path,
) -> Result<(Vec<StagedDeliverableFile>, (u64, u64)), String> {
    if staging_dir.exists() {
        fs::remove_dir_all(staging_dir).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(staging_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staging_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    let staging_id = dir_dev_ino(staging_dir)?;

    let outbox = workspace.join("outbox");
    let Ok(ob_meta) = fs::symlink_metadata(&outbox) else {
        return Ok((Vec::new(), staging_id));
    };
    if ob_meta.file_type().is_symlink() || !ob_meta.is_dir() {
        return Err("outbox_not_regular_directory: outbox/ is a symlink or non-directory".into());
    }

    let mut ctx = OutboxStageWalk {
        staged: Vec::new(),
        seen_folded_files: BTreeSet::new(),
        seen_folded_dirs: BTreeSet::new(),
        total_bytes: 0,
    };
    stage_outbox_dir_recursive(&outbox, staging_dir, "", 1, &mut ctx)?;

    ctx.staged.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((ctx.staged, staging_id))
}

struct OutboxStageWalk {
    staged: Vec<StagedDeliverableFile>,
    seen_folded_files: BTreeSet<String>,
    seen_folded_dirs: BTreeSet<String>,
    total_bytes: u64,
}

fn stage_outbox_dir_recursive(
    cur_outbox: &Path,
    cur_staging: &Path,
    rel_prefix: &str,
    depth: usize,
    ctx: &mut OutboxStageWalk,
) -> Result<(), String> {
    if depth > MAX_OUTBOX_DEPTH {
        return Err(format!(
            "outbox_depth_exceeded: directory nesting exceeds {MAX_OUTBOX_DEPTH} levels"
        ));
    }

    for entry in fs::read_dir(cur_outbox).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let raw_name = entry.file_name();
        let Some(seg_name) = raw_name.to_str() else {
            return Err("outbox_invalid_name: non-UTF-8 filename in outbox/".into());
        };
        if seg_name == ".DS_Store" {
            continue;
        }

        let src_path = entry.path();
        let smeta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("stat {}: {e}", src_path.display()))?;
        if smeta.file_type().is_symlink() {
            return Err(format!(
                "outbox_symlink_refused: {} is a symbolic link",
                src_path.display()
            ));
        }

        validate_deliverable_segment(seg_name)?;
        let rel_name = if rel_prefix.is_empty() {
            seg_name.to_owned()
        } else {
            format!("{rel_prefix}/{seg_name}")
        };
        validate_deliverable_filename(&rel_name)?;
        let folded = fold_filename(&rel_name);

        if smeta.is_dir() {
            if ctx.seen_folded_files.contains(&folded) {
                return Err(format!(
                    "outbox_name_collision: directory {rel_name:?} collides with a file"
                ));
            }
            ctx.seen_folded_dirs.insert(folded);
            let dst_sub = cur_staging.join(seg_name);
            ensure_real_dir_nofollow_mode(&dst_sub, 0o700)?;
            stage_outbox_dir_recursive(&src_path, &dst_sub, &rel_name, depth + 1, ctx)?;
            continue;
        }

        if ctx.staged.len() >= MAX_OUTBOX_FILES {
            return Err(format!(
                "outbox_count_exceeded: more than {MAX_OUTBOX_FILES} files in outbox/"
            ));
        }
        if ctx.seen_folded_dirs.contains(&folded) || !ctx.seen_folded_files.insert(folded) {
            return Err(format!(
                "outbox_name_collision: case-folding collision on {rel_name:?}"
            ));
        }

        let mut src_file = open_regular_nofollow_ro(&src_path)?;
        let meta = src_file.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err(format!("outbox_non_regular_file: {rel_name:?}"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 {
                return Err(format!(
                    "outbox_hardlink_refused: {rel_name:?} has nlink={}",
                    meta.nlink()
                ));
            }
        }
        let size = meta.len();
        if size > MAX_SINGLE_OUTBOX_BYTES {
            return Err(format!(
                "outbox_file_too_large: {rel_name:?} ({size} bytes)"
            ));
        }
        ctx.total_bytes = ctx.total_bytes.saturating_add(size);
        if ctx.total_bytes > MAX_TOTAL_OUTBOX_BYTES {
            return Err("outbox_total_size_exceeded: exceeds 128 MiB".into());
        }

        let dst_path = cur_staging.join(seg_name);
        let mut dst_file = create_regular_nofollow_0644(&dst_path, 0o600)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut copied = 0u64;
        loop {
            let n = src_file.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            copied += n as u64;
            if copied > size {
                return Err(format!("outbox_race_size_changed: {rel_name:?}"));
            }
            hasher.update(&buf[..n]);
            dst_file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
        dst_file.flush().map_err(|e| e.to_string())?;

        ctx.staged.push(StagedDeliverableFile {
            name: rel_name,
            size_bytes: copied,
            sha256: hex::encode(hasher.finalize()),
            imported: false,
        });
    }
    Ok(())
}

/// Descriptor-verified import of staged deliverables into `<vault>/contractors/<job_id>/`
/// (`D8 step 5`, `W6`, `W8`):
/// - Verifies `staging_dir` `(dev, ino)` equals `expected_staging_id` (no directory swap);
/// - Opens each staged file with `O_NOFOLLOW | O_NONBLOCK`, checking `is_file()`, `nlink == 1`,
///   exact byte count, and exact `SHA-256` recorded at intake;
/// - Writes into `<vault>/contractors/<job_id>/<name>` (strictly outside `.git`, `.advance`,
///   `.agent`, `.runtime`, skills, hooks, or runtime configs) with mode `0644` (no execute bit)
///   and macOS `com.apple.quarantine` xattr;
/// - Records one provenance git commit if `<vault>/.git` exists.
pub async fn import_staged_deliverables_to_vault(
    staging_dir: &Path,
    expected_staging_id: (u64, u64),
    expected_files: &[StagedDeliverableFile],
    selected_names: Option<&[String]>,
    vault_home: &Path,
    job_id: &str,
    recipe_id: &str,
    git_queue: Option<&dyn advance_git::GitCommitQueue>,
    maintainer: Option<&Arc<cap_fs::MetaMaintainer>>,
) -> Result<DeliverableImportReceipt, String> {
    validate_job_id_token(job_id)?;

    let live_staging_id = dir_dev_ino(staging_dir)?;
    if live_staging_id != expected_staging_id {
        return Err("import_staging_folder_swapped: staging directory identity mismatch".into());
    }

    // Ensure `<vault>/contractors` and `<vault>/contractors/<job_id>` are real directories (never
    // symlinks into `.git` or `.advance`).
    let contractors_dir = vault_home.join("contractors");
    ensure_real_dir_nofollow(&contractors_dir)?;
    let target_dir = contractors_dir.join(job_id);
    ensure_real_dir_nofollow(&target_dir)?;

    let mut existing_folded_files: BTreeSet<String> = BTreeSet::new();
    let mut existing_folded_dirs: BTreeSet<String> = BTreeSet::new();
    collect_existing_target_entries(
        &target_dir,
        "",
        0,
        &mut existing_folded_files,
        &mut existing_folded_dirs,
    )?;

    let to_import: Vec<&StagedDeliverableFile> = match selected_names {
        Some(names) => {
            let mut picked = Vec::new();
            for n in names {
                let item = expected_files
                    .iter()
                    .find(|f| &f.name == n)
                    .ok_or_else(|| format!("import_unknown_file: {n:?} not in staged manifest"))?;
                picked.push(item);
            }
            picked
        }
        None => expected_files.iter().collect(),
    };

    if to_import.is_empty() {
        return Err("import_empty: no staged deliverables to import".into());
    }

    let mut imported_rel_paths = Vec::new();
    let mut imported_meta_records: Vec<(PathBuf, String, String, Vec<u8>)> = Vec::new();
    let mut nested_dir_records: Vec<(PathBuf, String)> = Vec::new();
    for item in to_import {
        validate_deliverable_filename(&item.name)?;

        let segments: Vec<&str> = item.name.split('/').collect();
        let mut cur_staging_dir = staging_dir.to_path_buf();
        let mut cur_target_dir = target_dir.clone();
        let mut prefix_acc = String::new();
        for dir_seg in &segments[..segments.len().saturating_sub(1)] {
            if !prefix_acc.is_empty() {
                prefix_acc.push('/');
            }
            prefix_acc.push_str(dir_seg);
            let folded_dir = fold_filename(&prefix_acc);
            if existing_folded_files.contains(&folded_dir) {
                return Err(format!(
                    "import_name_collision: parent folder {:?} collides with an existing file in contractors/{job_id}/",
                    prefix_acc
                ));
            }
            existing_folded_dirs.insert(folded_dir);

            cur_staging_dir.push(dir_seg);
            verify_existing_real_dir_nofollow(&cur_staging_dir)?;

            let parent_before = cur_target_dir.clone();
            cur_target_dir.push(dir_seg);
            ensure_real_dir_nofollow(&cur_target_dir)?;
            nested_dir_records.push((parent_before, (*dir_seg).to_string()));
        }

        let folded = fold_filename(&item.name);
        if existing_folded_dirs.contains(&folded) || !existing_folded_files.insert(folded) {
            return Err(format!(
                "import_name_collision: {:?} collides with an existing entry in contractors/{job_id}/",
                item.name
            ));
        }

        let leaf_name = segments.last().copied().unwrap_or(&item.name);
        let staged_path = cur_staging_dir.join(leaf_name);
        let mut src = open_regular_nofollow_ro(&staged_path)?;
        let meta = src.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err(format!("import_not_regular: {:?}", item.name));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 {
                return Err(format!(
                    "import_staged_hardlink_refused: {:?} has nlink={}",
                    item.name,
                    meta.nlink()
                ));
            }
        }
        if meta.len() != item.size_bytes {
            return Err(format!(
                "import_integrity_mismatch: {:?} size changed after intake",
                item.name
            ));
        }

        let mut bytes = Vec::with_capacity(item.size_bytes as usize);
        src.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        if bytes.len() as u64 != item.size_bytes {
            return Err("import_integrity_mismatch: read length mismatch".into());
        }
        let actual_sha = hex::encode(Sha256::digest(&bytes));
        if actual_sha != item.sha256 {
            return Err(format!(
                "import_integrity_mismatch: {:?} SHA-256 changed after intake",
                item.name
            ));
        }

        if let Some(m) = maintainer {
            if cap_fs::meta_schema::is_markdown_name(leaf_name)
                && bytes.len() <= 4 * 1024 * 1024
                && std::str::from_utf8(&bytes).is_ok()
            {
                let schema = m.schema();
                let mut ids = cap_fs::UlidIdSource;
                if let Ok(normalized) = cap_fs::normalize_imported_markdown_frontmatter(
                    leaf_name,
                    &bytes,
                    None,
                    None,
                    &schema,
                    &mut ids,
                    chrono::Utc::now(),
                ) {
                    bytes = normalized;
                }
            }
        }

        let dst_path = cur_target_dir.join(leaf_name);
        let mut dst = create_regular_nofollow_0644(&dst_path, 0o644)?;
        dst.write_all(&bytes).map_err(|e| e.to_string())?;
        dst.flush().map_err(|e| e.to_string())?;
        drop(dst);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o644))
                .map_err(|e| e.to_string())?;
        }
        apply_macos_quarantine(&dst_path);

        let rel_path = format!("contractors/{job_id}/{}", item.name);
        let head_for_meta = if bytes.len() <= cap_fs::MAX_FRONTMATTER_BLOCK_BYTES + 4096 {
            bytes
        } else {
            bytes[..cap_fs::MAX_FRONTMATTER_BLOCK_BYTES + 4096].to_vec()
        };
        imported_meta_records.push((
            cur_target_dir.clone(),
            rel_path.clone(),
            leaf_name.to_string(),
            head_for_meta,
        ));
        imported_rel_paths.push(rel_path);
    }

    let mut git_commit_paths = imported_rel_paths.clone();
    let mut pending_enrichment_paths = Vec::new();
    if let Some(m) = maintainer {
        let sidecars = sync_contractor_import_meta(
            m,
            vault_home,
            &contractors_dir,
            job_id,
            &nested_dir_records,
            &imported_meta_records,
            &mut pending_enrichment_paths,
        )
        .await;
        for sc in sidecars {
            if !git_commit_paths.contains(&sc) {
                git_commit_paths.push(sc);
            }
        }
    }

    let commit_oid = commit_imported_files_if_git_repo(
        vault_home,
        job_id,
        recipe_id,
        &git_commit_paths,
        git_queue,
    )
    .await?;

    if let Some(m) = maintainer {
        for rel in &imported_rel_paths {
            m.notify_record_change(cap_fs::RecordChange {
                index_agent: "",
                index_path: rel,
                event_agent: "contractor",
                op: "contractor_import",
            })
            .await;
        }
        if !pending_enrichment_paths.is_empty() {
            m.notify_enrichment_needed(pending_enrichment_paths, false);
        }
    }

    Ok(DeliverableImportReceipt {
        job_id: job_id.to_owned(),
        vault_directory: format!("contractors/{job_id}"),
        imported_files: imported_rel_paths,
        commit_oid,
    })
}

async fn sync_contractor_import_meta(
    m: &Arc<cap_fs::MetaMaintainer>,
    vault_home: &Path,
    contractors_dir: &Path,
    job_id: &str,
    nested_dirs: &[(PathBuf, String)],
    imported_files: &[(PathBuf, String, String, Vec<u8>)],
    pending_enrichment_paths: &mut Vec<String>,
) -> Vec<String> {
    let _guard = m.acquire().await;
    let mut touched_dirs: Vec<PathBuf> = Vec::new();
    let mut ensure_collection_entry = |parent_dir: &Path, child_name: &str, meta: Option<cap_fs::MetaFile>| -> Option<cap_fs::MetaFile> {
        let already_ok = meta
            .as_ref()
            .and_then(|mf| mf.entries.get(child_name))
            .is_some_and(|e| {
                e.id.as_deref().is_some_and(cap_fs::is_valid_entity_id_str)
                    && !e.r#type.trim().is_empty()
            });
        if already_ok {
            return None;
        }
        let (mut next, _) = m.add_entry_for_write(meta, child_name, &[]).ok()?;
        if let Some(entry) = next.entries.get_mut(child_name) {
            use cap_fs::IdSource as _;
            if !entry
                .id
                .as_deref()
                .is_some_and(cap_fs::is_valid_entity_id_str)
            {
                entry.id = Some(cap_fs::UlidIdSource.next_id());
            }
            entry.r#type = "collection".to_string();
        }
        if !touched_dirs.iter().any(|d| d == parent_dir) {
            touched_dirs.push(parent_dir.to_path_buf());
        }
        Some(next)
    };

    if let Ok(pre) = m.load(vault_home).await {
        if let Some(next) = ensure_collection_entry(vault_home, "contractors", pre) {
            let _ = m.write(vault_home, &next).await;
        }
    }
    if let Ok(pre) = m.load(contractors_dir).await {
        if let Some(next) = ensure_collection_entry(contractors_dir, job_id, pre) {
            let _ = m.write(contractors_dir, &next).await;
        }
    }
    for (parent_dir, child_dir_name) in nested_dirs {
        if let Ok(pre) = m.load(parent_dir).await {
            if let Some(next) = ensure_collection_entry(parent_dir, child_dir_name, pre) {
                let _ = m.write(parent_dir, &next).await;
            }
        }
    }
    for (parent_dir, rel_path, leaf_name, body) in imported_files {
        if let Ok(pre) = m.load(parent_dir).await {
            if let Ok((next, _)) = m.add_entry_for_write(pre, leaf_name, body) {
                if next
                    .entries
                    .get(leaf_name)
                    .is_some_and(|e| e.description.starts_with("[pending] "))
                {
                    pending_enrichment_paths.push(rel_path.clone());
                }
                if m.write(parent_dir, &next).await.is_ok()
                    && !touched_dirs.iter().any(|d| d == parent_dir)
                {
                    touched_dirs.push(parent_dir.clone());
                }
            }
        }
    }

    let mut sidecar_rels = Vec::new();
    for dir in touched_dirs {
        let sc_abs = dir.join(".meta.yaml");
        if sc_abs.exists() {
            if let Ok(rel) = sc_abs.strip_prefix(vault_home) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if !rel_str.is_empty() {
                    sidecar_rels.push(rel_str);
                }
            }
        }
    }
    sidecar_rels
}

async fn commit_imported_files_if_git_repo(
    vault_home: &Path,
    job_id: &str,
    recipe_id: &str,
    rel_paths: &[String],
    git_queue: Option<&dyn advance_git::GitCommitQueue>,
) -> Result<Option<String>, String> {
    let Some(queue) = git_queue else {
        return Ok(None);
    };
    if !vault_home.join(".git").exists() {
        return Ok(None);
    }
    let pathbufs: Vec<PathBuf> = rel_paths.iter().map(PathBuf::from).collect();
    let msg = format!(
        "import contractor job {job_id} (recipe: {recipe_id}, files: {})",
        rel_paths.len()
    );
    let req = advance_git::CommitRequest::new(
        "contractors",
        msg,
        pathbufs,
        advance_git::CommitType::Micro,
        "contractor-import",
    );
    let rx = queue.submit(req);
    let oid = rx
        .await
        .map_err(|e| format!("git commit queue channel closed: {e}"))?
        .map_err(|e| format!("git commit failed: {e}"))?;
    Ok(Some(oid.to_string()))
}

fn validate_deliverable_segment(seg: &str) -> Result<(), String> {
    if seg.is_empty()
        || seg.len() > 120
        || seg.starts_with('.')
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
        || seg.chars().any(|c| c.is_control())
    {
        return Err(format!("invalid_deliverable_name: {seg:?}"));
    }
    let lower = seg.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        ".git" | ".gitignore" | ".gitattributes" | ".gitmodules" | "claude.md" | "agents.md"
    ) {
        return Err(format!("reserved_deliverable_name: {seg:?}"));
    }
    Ok(())
}

pub fn validate_deliverable_filename(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 240
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.chars().any(|c| c.is_control())
    {
        return Err(format!("invalid_deliverable_name: {name:?}"));
    }
    let mut count = 0usize;
    for seg in name.split('/') {
        count += 1;
        if count > MAX_OUTBOX_DEPTH {
            return Err(format!(
                "outbox_depth_exceeded: {name:?} exceeds {MAX_OUTBOX_DEPTH} path segments"
            ));
        }
        validate_deliverable_segment(seg)?;
    }
    Ok(())
}

fn collect_existing_target_entries(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    files: &mut BTreeSet<String>,
    dirs: &mut BTreeSet<String>,
) -> Result<(), String> {
    if depth > MAX_OUTBOX_DEPTH + 1 {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let Some(seg) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "target_dir_symlink_refused: {} is a symbolic link",
                p.display()
            ));
        }
        let rel = if rel_prefix.is_empty() {
            seg
        } else {
            format!("{rel_prefix}/{seg}")
        };
        if meta.is_dir() {
            dirs.insert(fold_filename(&rel));
            collect_existing_target_entries(&p, &rel, depth + 1, files, dirs)?;
        } else {
            files.insert(fold_filename(&rel));
        }
    }
    Ok(())
}

fn validate_job_id_token(job_id: &str) -> Result<(), String> {
    if job_id.is_empty()
        || job_id.len() > 64
        || !job_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("invalid_job_id".into());
    }
    Ok(())
}

fn fold_filename(name: &str) -> String {
    name.trim().to_lowercase()
}

fn verify_existing_real_dir_nofollow(dir: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "target_dir_symlink_refused: {} is not a real directory",
            dir.display()
        ));
    }
    Ok(())
}

fn ensure_real_dir_nofollow_mode(dir: &Path, mode: u32) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "target_dir_symlink_refused: {} is not a real directory",
                    dir.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(mode);
            }
            #[cfg(not(unix))]
            let _ = mode;
            builder.create(dir).map_err(|e| e.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

fn ensure_real_dir_nofollow(dir: &Path) -> Result<(), String> {
    ensure_real_dir_nofollow_mode(dir, 0o755)
}

fn dir_dev_ino(dir: &Path) -> Result<(u64, u64), String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!("{} is not a real directory", dir.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        Ok((0, 0))
    }
}

fn open_regular_nofollow_ro(path: &Path) -> Result<File, String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = f.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    Ok(f)
}

fn create_regular_nofollow_0644(path: &Path, mode: u32) -> Result<File, String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))
}

fn apply_macos_quarantine(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        if let Some(s) = path.to_str() {
            if let (Ok(p_c), Ok(attr_c)) = (CString::new(s), CString::new("com.apple.quarantine")) {
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let val = format!("0083;{secs:08x};Along;");
                unsafe {
                    let _ = libc::setxattr(
                        p_c.as_ptr(),
                        attr_c.as_ptr(),
                        val.as_ptr().cast(),
                        val.len(),
                        0,
                        libc::XATTR_NOFOLLOW,
                    );
                }
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
    }
}
