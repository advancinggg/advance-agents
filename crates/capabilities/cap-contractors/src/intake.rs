//! CONTRACT-254 — External input copy (`D4`), post-exit `outbox/` staging (`D8 step 4`), and
//! descriptor-verified (`O_NOFOLLOW`, `nlink == 1`, SHA-256, `0644` no-exec, `com.apple.quarantine`)
//! Vault deliverable import (`D8 step 5`).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use advance_shared_types::security_validator::{LeakDetector, ScanContext, ScanResult};
use advance_shared_types::workspace_path::{
    classify_component, is_agent_dir_name, normalize_workspace_path, policy_skeleton,
    portable_name_key, ComponentClass,
};
use cap_sandbox::validate_root_disjoint_from_homes;
use sha2::{Digest, Sha256};

use crate::model::{
    DeliverableConflictPolicy, DeliverableImportOptions, DeliverableImportReceipt,
    InputFilePreview, SkippedDeliverableFile, StagedDeliverableFile, StagedDeliverableSliceView,
};

const MAX_TEXT_SCAN_BYTES: u64 = 512 * 1024;
const MAX_OUTBOX_FILES: usize = 256;
const MAX_OUTBOX_DEPTH: usize = 12;
const MAX_SINGLE_OUTBOX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_OUTBOX_BYTES: u64 = 128 * 1024 * 1024;
const MAX_DELIVERABLE_SLICE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_DELIVERABLE_SLICE_BYTES: usize = 1024 * 1024;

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

/// Classify whether a staged relative path is eligible to be imported into a Vault directory,
/// returning `(true, None)` when every component is a valid Vault `Normal` component, or
/// `(false, Some(reason))` for Vault-reserved runtime names (`*.sqlite`, `-wal`, `-shm`,
/// `-journal`, `.meta.yaml`, `.runtime`, `.advance`, `.triggers`, `.sub`, `.git`, `.~advance-*`),
/// OS/editor junk, VCS/agent control files, or hidden dot-paths.
pub fn classify_vault_deliverable_eligibility(rel_name: &str) -> (bool, Option<String>) {
    if rel_name.is_empty() {
        return (false, Some("Empty deliverable path".into()));
    }
    for seg in rel_name.split('/') {
        if seg.is_empty() {
            return (false, Some("Empty deliverable path segment".into()));
        }
        if seg.starts_with('.') {
            return (
                false,
                Some("Hidden dotfile or directory (cannot be imported into Vault)".into()),
            );
        }
        let lower = seg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "claude.md" | "agents.md" | ".gitignore" | ".gitattributes" | ".gitmodules"
        ) {
            return (
                false,
                Some("Reserved agent or VCS control file (cannot be imported into Vault)".into()),
            );
        }
        if is_agent_dir_name(seg) {
            return (
                false,
                Some("Reserved .agent directory name (cannot be imported into Vault)".into()),
            );
        }
        match classify_component(seg, false) {
            ComponentClass::Normal => {}
            ComponentClass::Private => {
                let skel = policy_skeleton(seg);
                let trimmed = skel.trim_end_matches(['.', ' ']);
                let is_sqlite = [".sqlite", ".sqlite-wal", ".sqlite-shm", ".sqlite-journal"]
                    .iter()
                    .any(|sfx| trimmed.ends_with(sfx));
                let reason = if is_sqlite {
                    "Vault reserved SQLite format (cannot be imported into Vault)"
                } else {
                    "Vault reserved runtime format (cannot be imported into Vault)"
                };
                return (false, Some(reason.into()));
            }
            ComponentClass::Junk => {
                return (
                    false,
                    Some("System or editor scratch file (skipped by Vault)".into()),
                );
            }
            ComponentClass::ReadOnly(_) => {
                return (
                    false,
                    Some("Vault read-only protected path (cannot be imported into Vault)".into()),
                );
            }
        }
    }
    (true, None)
}

/// Stage regular files (including nested subdirectories such as `css/styles.css` or
/// `assets/images/logo.svg`) from `<workspace>/outbox/` (falling back to non-input user outputs
/// created directly under `<workspace>/` when `outbox/` is empty) into `<staging_dir>` AFTER all
/// job processes have exited (`D8 step 4`, `W6`). Refuses symlinks, hard links (`nlink > 1`),
/// FIFOs, devices, hidden/dot files & folders (silently ignoring `.DS_Store`), invalid names, and
/// oversized files. Vault-reserved formats such as `*.sqlite*` are staged safely outside the Vault
/// with `vault_importable = false` so operators can inspect or save them locally in `View Output`
/// while Vault import skips them automatically.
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

    let mut ctx = OutboxStageWalk {
        staged: Vec::new(),
        seen_folded_files: BTreeSet::new(),
        seen_folded_dirs: BTreeSet::new(),
        total_bytes: 0,
    };

    let outbox = workspace.join("outbox");
    if let Ok(ob_meta) = fs::symlink_metadata(&outbox) {
        if ob_meta.file_type().is_symlink() || !ob_meta.is_dir() {
            return Err(
                "outbox_not_regular_directory: outbox/ is a symlink or non-directory".into(),
            );
        }
        stage_outbox_dir_recursive(&outbox, staging_dir, "", 1, false, &mut ctx)?;
    }

    // Fallback: if the external harness wrote its deliverable folder/files directly in its sandbox
    // `cwd` (`<workspace>/`) rather than `<workspace>/outbox/`, collect those regular outputs while
    // excluding `outbox/`, `inputs/`, `inbox/`, dotfiles, and transient toolchain build caches.
    if ctx.staged.is_empty() {
        if let Ok(ws_meta) = fs::symlink_metadata(workspace) {
            if !ws_meta.file_type().is_symlink() && ws_meta.is_dir() {
                stage_outbox_dir_recursive(workspace, staging_dir, "", 1, true, &mut ctx)?;
            }
        }
    }

    ctx.staged.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((ctx.staged, staging_id))
}

/// Stage explicit `<workspace>/outbox/` deliverables if non-empty, or else stage only the
/// regular files listed in `changed_rel_paths` (`CONTRACT-258` project-task changed deliverables)
/// so large repositories only stage files added or modified by the task rather than untouched
/// baseline repository files.
pub fn stage_project_task_deliverables(
    workspace: &Path,
    changed_rel_paths: &[String],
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

    let mut ctx = OutboxStageWalk {
        staged: Vec::new(),
        seen_folded_files: BTreeSet::new(),
        seen_folded_dirs: BTreeSet::new(),
        total_bytes: 0,
    };

    let outbox = workspace.join("outbox");
    if let Ok(ob_meta) = fs::symlink_metadata(&outbox) {
        if !ob_meta.file_type().is_symlink() && ob_meta.is_dir() {
            stage_outbox_dir_recursive(&outbox, staging_dir, "", 1, false, &mut ctx)?;
        }
    }

    if ctx.staged.is_empty() {
        for rel in changed_rel_paths {
            if ctx.staged.len() >= MAX_OUTBOX_FILES {
                break;
            }
            let clean = rel.trim().trim_start_matches('/');
            if clean.is_empty() || validate_deliverable_filename(clean).is_err() {
                continue;
            }
            let parts: Vec<&str> = clean.split('/').collect();
            if parts.len() > MAX_OUTBOX_DEPTH
                || parts
                    .iter()
                    .enumerate()
                    .any(|(idx, seg)| is_workspace_fallback_excluded_entry(seg, idx + 1))
            {
                continue;
            }
            // Verify no intermediate segment in `workspace` is a symlink.
            let mut cur_src = workspace.to_path_buf();
            let mut symlink_found = false;
            for seg in &parts[..parts.len() - 1] {
                cur_src.push(seg);
                match fs::symlink_metadata(&cur_src) {
                    Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
                    _ => {
                        symlink_found = true;
                        break;
                    }
                }
            }
            if symlink_found {
                continue;
            }
            let src_path = cur_src.join(parts[parts.len() - 1]);
            let Ok(smeta) = fs::symlink_metadata(&src_path) else {
                continue;
            };
            if smeta.file_type().is_symlink() || !smeta.is_file() {
                continue;
            }
            let folded = fold_filename(clean);
            if ctx.seen_folded_dirs.contains(&folded) || !ctx.seen_folded_files.insert(folded) {
                continue;
            }
            let Ok(mut src_file) = open_regular_nofollow_ro(&src_path) else {
                continue;
            };
            let Ok(meta) = src_file.metadata() else {
                continue;
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 {
                    continue;
                }
            }
            let size = meta.len();
            if size > MAX_SINGLE_OUTBOX_BYTES
                || ctx.total_bytes.saturating_add(size) > MAX_TOTAL_OUTBOX_BYTES
            {
                continue;
            }

            let mut cur_dst = staging_dir.to_path_buf();
            for seg in &parts[..parts.len() - 1] {
                cur_dst.push(seg);
                ensure_real_dir_nofollow_mode(&cur_dst, 0o700)?;
                let dir_rel = cur_dst
                    .strip_prefix(staging_dir)
                    .ok()
                    .and_then(|p| p.to_str())
                    .unwrap_or("");
                if !dir_rel.is_empty() {
                    ctx.seen_folded_dirs.insert(fold_filename(dir_rel));
                }
            }
            let dst_path = cur_dst.join(parts[parts.len() - 1]);
            let Ok(mut dst_file) = create_regular_nofollow_0644(&dst_path, 0o600) else {
                continue;
            };
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 32 * 1024];
            let mut copied = 0u64;
            let mut copy_ok = true;
            loop {
                match src_file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        copied += n as u64;
                        if copied > size || dst_file.write_all(&buf[..n]).is_err() {
                            copy_ok = false;
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                    Err(_) => {
                        copy_ok = false;
                        break;
                    }
                }
            }
            if !copy_ok || dst_file.flush().is_err() {
                let _ = fs::remove_file(&dst_path);
                continue;
            }
            ctx.total_bytes = ctx.total_bytes.saturating_add(copied);
            let (vault_importable, vault_skip_reason) =
                classify_vault_deliverable_eligibility(clean);
            ctx.staged.push(StagedDeliverableFile {
                name: clean.to_owned(),
                size_bytes: copied,
                sha256: hex::encode(hasher.finalize()),
                imported: false,
                vault_importable,
                vault_skip_reason,
            });
        }
    }

    ctx.staged.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((ctx.staged, staging_id))
}

struct OutboxStageWalk {
    staged: Vec<StagedDeliverableFile>,
    seen_folded_files: BTreeSet<String>,
    seen_folded_dirs: BTreeSet<String>,
    total_bytes: u64,
}

fn is_workspace_fallback_excluded_entry(seg_name: &str, depth: usize) -> bool {
    if seg_name.starts_with('.') {
        return true;
    }
    let lower = seg_name.to_ascii_lowercase();
    if depth == 1 && matches!(lower.as_str(), "outbox" | "inputs" | "inbox") {
        return true;
    }
    matches!(
        lower.as_str(),
        "node_modules"
            | "target"
            | "__pycache__"
            | "venv"
            | "pods"
            | "deriveddata"
            | "claude.md"
            | "agents.md"
    )
}

fn stage_outbox_dir_recursive(
    cur_outbox: &Path,
    cur_staging: &Path,
    rel_prefix: &str,
    depth: usize,
    workspace_fallback: bool,
    ctx: &mut OutboxStageWalk,
) -> Result<(), String> {
    if depth > MAX_OUTBOX_DEPTH {
        if workspace_fallback {
            return Ok(());
        }
        return Err(format!(
            "outbox_depth_exceeded: directory nesting exceeds {MAX_OUTBOX_DEPTH} levels"
        ));
    }

    for entry in fs::read_dir(cur_outbox).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let raw_name = entry.file_name();
        let Some(seg_name) = raw_name.to_str() else {
            if workspace_fallback {
                continue;
            }
            return Err("outbox_invalid_name: non-UTF-8 filename in outbox/".into());
        };
        if seg_name == ".DS_Store"
            || (workspace_fallback && is_workspace_fallback_excluded_entry(seg_name, depth))
        {
            continue;
        }

        let src_path = entry.path();
        let smeta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("stat {}: {e}", src_path.display()))?;
        if smeta.file_type().is_symlink() {
            if workspace_fallback {
                continue;
            }
            return Err(format!(
                "outbox_symlink_refused: {} is a symbolic link",
                src_path.display()
            ));
        }

        if let Err(e) = validate_deliverable_segment(seg_name) {
            if workspace_fallback {
                continue;
            }
            return Err(e);
        }
        let rel_name = if rel_prefix.is_empty() {
            seg_name.to_owned()
        } else {
            format!("{rel_prefix}/{seg_name}")
        };
        if let Err(e) = validate_deliverable_filename(&rel_name) {
            if workspace_fallback {
                continue;
            }
            return Err(e);
        }
        let folded = fold_filename(&rel_name);

        if smeta.is_dir() {
            if ctx.seen_folded_files.contains(&folded) {
                if workspace_fallback {
                    continue;
                }
                return Err(format!(
                    "outbox_name_collision: directory {rel_name:?} collides with a file"
                ));
            }
            ctx.seen_folded_dirs.insert(folded.clone());
            let dst_sub = cur_staging.join(seg_name);
            ensure_real_dir_nofollow_mode(&dst_sub, 0o700)?;
            let before_count = ctx.staged.len();
            stage_outbox_dir_recursive(
                &src_path,
                &dst_sub,
                &rel_name,
                depth + 1,
                workspace_fallback,
                ctx,
            )?;
            if workspace_fallback && ctx.staged.len() == before_count {
                let _ = fs::remove_dir(&dst_sub);
            }
            continue;
        }

        if ctx.staged.len() >= MAX_OUTBOX_FILES {
            if workspace_fallback {
                break;
            }
            return Err(format!(
                "outbox_count_exceeded: more than {MAX_OUTBOX_FILES} files in outbox/"
            ));
        }
        if ctx.seen_folded_dirs.contains(&folded) || !ctx.seen_folded_files.insert(folded) {
            if workspace_fallback {
                continue;
            }
            return Err(format!(
                "outbox_name_collision: case-folding collision on {rel_name:?}"
            ));
        }

        let mut src_file = match open_regular_nofollow_ro(&src_path) {
            Ok(f) => f,
            Err(e) => {
                if workspace_fallback {
                    continue;
                }
                return Err(e);
            }
        };
        let meta = src_file.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            if workspace_fallback {
                continue;
            }
            return Err(format!("outbox_non_regular_file: {rel_name:?}"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 {
                if workspace_fallback {
                    continue;
                }
                return Err(format!(
                    "outbox_hardlink_refused: {rel_name:?} has nlink={}",
                    meta.nlink()
                ));
            }
        }
        let size = meta.len();
        if size > MAX_SINGLE_OUTBOX_BYTES {
            if workspace_fallback {
                continue;
            }
            return Err(format!(
                "outbox_file_too_large: {rel_name:?} ({size} bytes)"
            ));
        }
        if ctx.total_bytes.saturating_add(size) > MAX_TOTAL_OUTBOX_BYTES {
            if workspace_fallback {
                continue;
            }
            return Err("outbox_total_size_exceeded: exceeds 128 MiB".into());
        }
        ctx.total_bytes = ctx.total_bytes.saturating_add(size);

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

        let (vault_importable, vault_skip_reason) =
            classify_vault_deliverable_eligibility(&rel_name);
        ctx.staged.push(StagedDeliverableFile {
            name: rel_name,
            size_bytes: copied,
            sha256: hex::encode(hasher.finalize()),
            imported: false,
            vault_importable,
            vault_skip_reason,
        });
    }
    Ok(())
}

/// Read a bounded byte slice from a descriptor-verified staged deliverable (`O_NOFOLLOW`,
/// `nlink == 1`, `(dev, ino)` match against `expected_staging_id`, exact byte length check) so the
/// `View Output` deliverable explorer can preview Markdown, isolated multi-file HTML sites, images,
/// PDFs, and Range-streamed video/audio while keeping deliverables strictly outside the Vault.
pub fn read_staged_deliverable_slice(
    staging_dir: &Path,
    expected_staging_id: (u64, u64),
    expected_files: &[StagedDeliverableFile],
    job_id: &str,
    rel_path: &str,
    offset: u64,
    max_bytes: usize,
) -> Result<StagedDeliverableSliceView, String> {
    validate_job_id_token(job_id)?;
    let live_staging_id = dir_dev_ino(staging_dir)?;
    if live_staging_id != expected_staging_id {
        return Err("import_staging_folder_swapped: staging directory identity mismatch".into());
    }
    let item = expected_files
        .iter()
        .find(|f| f.name == rel_path)
        .ok_or_else(|| format!("deliverable_not_found: {rel_path:?} not in staged manifest"))?;
    validate_deliverable_filename(&item.name)?;

    let segments: Vec<&str> = item.name.split('/').collect();
    let mut cur_dir = staging_dir.to_path_buf();
    for dir_seg in &segments[..segments.len().saturating_sub(1)] {
        cur_dir.push(dir_seg);
        verify_existing_real_dir_nofollow(&cur_dir)?;
    }
    let leaf_name = segments.last().copied().unwrap_or(&item.name);
    let staged_path = cur_dir.join(leaf_name);
    let mut file = open_regular_nofollow_ro(&staged_path)?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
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

    let capped_max = if max_bytes == 0 {
        DEFAULT_DELIVERABLE_SLICE_BYTES
    } else {
        max_bytes.min(MAX_DELIVERABLE_SLICE_BYTES)
    };
    let clamped_offset = offset.min(item.size_bytes);
    let to_read = (item.size_bytes - clamped_offset).min(capped_max as u64) as usize;
    let mut buf = vec![0u8; to_read];
    if to_read > 0 {
        file.seek(SeekFrom::Start(clamped_offset))
            .map_err(|e| e.to_string())?;
        file.read_exact(&mut buf).map_err(|e| e.to_string())?;
    }
    let eof = clamped_offset + (buf.len() as u64) >= item.size_bytes;
    Ok(StagedDeliverableSliceView {
        job_id: job_id.to_owned(),
        path: item.name.clone(),
        total_bytes: item.size_bytes,
        offset: clamped_offset,
        length: buf.len(),
        eof,
        sha256: item.sha256.clone(),
        content_type: infer_deliverable_content_type(&item.name).to_owned(),
        base64: encode_base64_standard(&buf),
    })
}

pub fn infer_deliverable_content_type(rel_name: &str) -> &'static str {
    let ext = Path::new(rel_name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" | "cjs" => "text/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "md" | "markdown" => "text/markdown; charset=utf-8",
        "yaml" | "yml" => "application/yaml; charset=utf-8",
        "toml" => "application/toml; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "tsv" => "text/tab-separated-values; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "txt" | "log" | "py" | "rs" | "swift" | "go" | "sh" | "ts" | "tsx" | "jsx" | "c"
        | "cpp" | "h" | "hpp" | "java" | "kt" | "rb" | "sql" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "avif" => "image/avif",
        "heic" | "heif" => "image/heic",
        "pdf" => "application/pdf",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "ogv" => "video/ogg",
        "mp3" => "audio/mpeg",
        "m4a" | "aac" => "audio/mp4",
        "wav" => "audio/wav",
        "ogg" | "oga" => "audio/ogg",
        "flac" => "audio/flac",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "sqlite" | "db" => "application/vnd.sqlite3",
        _ => "application/octet-stream",
    }
}

fn encode_base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Backward-compatible wrapper importing staged deliverables into `<vault>/contractors/<job_id>/`
/// with default `Fail` conflict policy.
#[allow(clippy::too_many_arguments)]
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
    let opts = DeliverableImportOptions {
        selected_names: selected_names.map(|s| s.to_vec()),
        destination_dir: None,
        strip_prefix: None,
        conflict_policy: DeliverableConflictPolicy::Fail,
    };
    import_staged_deliverables_with_options(
        staging_dir,
        expected_staging_id,
        expected_files,
        &opts,
        vault_home,
        job_id,
        recipe_id,
        git_queue,
        maintainer,
    )
    .await
}

struct PlannedDeliverableWrite {
    rel_in_target: String,
    verified_bytes: Vec<u8>,
    overwrite_existing_path: Option<PathBuf>,
}

fn validate_vault_destination_dir(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let normalized = normalize_workspace_path(trimmed, false)
        .map_err(|_| format!("invalid_destination_dir: {raw:?}"))?;
    for seg in normalized.split('/') {
        if seg.is_empty()
            || seg.starts_with('.')
            || is_agent_dir_name(seg)
            || classify_component(seg, false) != ComponentClass::Normal
        {
            return Err(format!(
                "invalid_destination_dir: segment {seg:?} is reserved or hidden in Vault"
            ));
        }
    }
    Ok(normalized)
}

fn find_existing_portable_child(
    parent_dir: &Path,
    target_seg: &str,
) -> Result<Option<(String, PathBuf, fs::Metadata)>, String> {
    let want_key = portable_name_key(target_seg);
    let Ok(rd) = fs::read_dir(parent_dir) else {
        return Ok(None);
    };
    for entry in rd {
        let entry = entry.map_err(|e| e.to_string())?;
        let Some(existing_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if portable_name_key(&existing_name) == want_key {
            let p = entry.path();
            let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
            return Ok(Some((existing_name, p, meta)));
        }
    }
    Ok(None)
}

/// Descriptor-verified import of selected staged files or folders into a user-chosen Vault
/// directory (`D8 step 5`, `W6`, `W8`, unified single-track metadata):
/// - Verifies `staging_dir` `(dev, ino)` equals `expected_staging_id` (no directory swap);
/// - Expands both file paths and folder prefixes in `options.selected_names`;
/// - Automatically skips Vault-reserved formats (`*.sqlite`, `-wal`, `-shm`, `-journal`, etc.),
///   recording them in `receipt.skipped_files` instead of polluting the Vault or failing Git;
/// - Pre-flights every target path before mutating Vault disk: under `Fail`, reports all colliding
///   Vault relative paths (`import_name_collision: path1|path2`); under `Skip`, records collisions
///   in `receipt.skipped_files`; under `Overwrite`, preserves existing Markdown `e-<ULID>` entity
///   IDs and updates files atomically;
/// - Normalizes Markdown frontmatter, maintains `.meta.yaml` sidecars from Vault root through every
///   created ancestor & nested directory, commits files + sidecars in one Git commit, and triggers
///   `SqliteEntityIndex` (`RecordObserver`) + background AI description enrichment.
#[allow(clippy::too_many_arguments)]
pub async fn import_staged_deliverables_with_options(
    staging_dir: &Path,
    expected_staging_id: (u64, u64),
    expected_files: &[StagedDeliverableFile],
    options: &DeliverableImportOptions,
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

    let dest_rel = match options.destination_dir.as_deref() {
        None => format!("contractors/{job_id}"),
        Some(raw) => validate_vault_destination_dir(raw)?,
    };

    // Verify existing prefix of `dest_rel` contains no symlinks or file-over-directory collisions
    // BEFORE pre-flighting individual deliverables.
    {
        let mut probe_dir = vault_home.to_path_buf();
        verify_existing_real_dir_nofollow(&probe_dir)?;
        if !dest_rel.is_empty() {
            for seg in dest_rel.split('/') {
                if !probe_dir.exists() {
                    break;
                }
                if let Some((_, existing_p, meta)) = find_existing_portable_child(&probe_dir, seg)?
                {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "target_dir_symlink_refused: {} is a symbolic link",
                            existing_p.display()
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(format!(
                            "import_directory_collision: destination folder segment {seg:?} collides with an existing file"
                        ));
                    }
                    probe_dir = existing_p;
                } else {
                    break;
                }
            }
        }
    }

    // Match selected file names AND selected folder prefixes (`"site"` matches `"site/..."`).
    let matched_items: Vec<&StagedDeliverableFile> = match options.selected_names.as_ref() {
        Some(patterns) => {
            let mut picked: Vec<&StagedDeliverableFile> = Vec::new();
            let mut seen_names = BTreeSet::new();
            for raw_pat in patterns {
                let pat = raw_pat.trim().trim_matches('/');
                if pat.is_empty() {
                    continue;
                }
                let folder_prefix = format!("{pat}/");
                let mut matched_any = false;
                for f in expected_files {
                    if f.name == pat || f.name.starts_with(&folder_prefix) {
                        matched_any = true;
                        if seen_names.insert(f.name.clone()) {
                            picked.push(f);
                        }
                    }
                }
                if !matched_any {
                    return Err(format!(
                        "import_unknown_file: {raw_pat:?} not in staged manifest"
                    ));
                }
            }
            picked
        }
        None => expected_files.iter().collect(),
    };

    if matched_items.is_empty() {
        return Err("import_empty: no staged deliverables to import".into());
    }

    let strip_pfx = options
        .strip_prefix
        .as_deref()
        .map(|s| s.trim().trim_matches('/'))
        .filter(|s| !s.is_empty())
        .map(|s| format!("{s}/"));

    let target_dir_preview = if dest_rel.is_empty() {
        vault_home.to_path_buf()
    } else {
        vault_home.join(&dest_rel)
    };

    let mut skipped_files: Vec<SkippedDeliverableFile> = Vec::new();
    let mut conflicts: Vec<String> = Vec::new();
    let mut planned_writes: Vec<PlannedDeliverableWrite> = Vec::new();
    let mut batch_seen_files: BTreeSet<String> = BTreeSet::new();
    let mut batch_seen_dirs: BTreeSet<String> = BTreeSet::new();

    for item in matched_items {
        validate_deliverable_filename(&item.name)?;

        let rel_in_target = if let Some(ref pfx) = strip_pfx {
            item.name
                .strip_prefix(pfx.as_str())
                .filter(|rest| !rest.is_empty())
                .unwrap_or(item.name.as_str())
                .to_owned()
        } else {
            item.name.clone()
        };
        let vault_rel_path = if dest_rel.is_empty() {
            rel_in_target.clone()
        } else {
            format!("{dest_rel}/{rel_in_target}")
        };

        let (eligible, reason_opt) = classify_vault_deliverable_eligibility(&vault_rel_path);
        if !eligible || !item.vault_importable {
            let reason = reason_opt
                .or_else(|| item.vault_skip_reason.clone())
                .unwrap_or_else(|| "Not importable into Vault".into());
            skipped_files.push(SkippedDeliverableFile {
                name: item.name.clone(),
                reason,
            });
            continue;
        }

        // Batch-internal collision check.
        let mut batch_prefix = String::new();
        let rel_segs: Vec<&str> = rel_in_target.split('/').collect();
        for dir_seg in &rel_segs[..rel_segs.len().saturating_sub(1)] {
            if !batch_prefix.is_empty() {
                batch_prefix.push('/');
            }
            batch_prefix.push_str(dir_seg);
            let folded_d = fold_filename(&batch_prefix);
            if batch_seen_files.contains(&folded_d) {
                return Err(format!(
                    "import_directory_collision: folder {batch_prefix:?} collides with another selected file"
                ));
            }
            batch_seen_dirs.insert(folded_d);
        }
        let folded_rel = fold_filename(&rel_in_target);
        if batch_seen_dirs.contains(&folded_rel) || !batch_seen_files.insert(folded_rel) {
            return Err(format!(
                "import_duplicate_target: multiple selected deliverables map to {vault_rel_path:?}"
            ));
        }

        // Descriptor-verify staged source file (`O_NOFOLLOW`, `nlink == 1`, exact size & SHA-256).
        let src_segs: Vec<&str> = item.name.split('/').collect();
        let mut cur_staging_dir = staging_dir.to_path_buf();
        for dir_seg in &src_segs[..src_segs.len().saturating_sub(1)] {
            cur_staging_dir.push(dir_seg);
            verify_existing_real_dir_nofollow(&cur_staging_dir)?;
        }
        let src_leaf = src_segs.last().copied().unwrap_or(&item.name);
        let staged_path = cur_staging_dir.join(src_leaf);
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

        // Pre-flight target Vault path without mutating disk yet.
        let mut probe_parent = target_dir_preview.clone();
        let mut parent_exists_on_disk = probe_parent.exists();
        for dir_seg in &rel_segs[..rel_segs.len().saturating_sub(1)] {
            if !parent_exists_on_disk {
                break;
            }
            if let Some((_, existing_p, emeta)) =
                find_existing_portable_child(&probe_parent, dir_seg)?
            {
                if emeta.file_type().is_symlink() {
                    return Err(format!(
                        "target_dir_symlink_refused: {} is a symbolic link",
                        existing_p.display()
                    ));
                }
                if !emeta.is_dir() {
                    return Err(format!(
                        "import_directory_collision: parent folder {dir_seg:?} collides with an existing file in Vault"
                    ));
                }
                probe_parent = existing_p;
            } else {
                parent_exists_on_disk = false;
            }
        }

        let dst_leaf = rel_segs.last().copied().unwrap_or(&rel_in_target);
        let mut overwrite_existing_path = None;
        if parent_exists_on_disk {
            if let Some((_, existing_p, emeta)) =
                find_existing_portable_child(&probe_parent, dst_leaf)?
            {
                if emeta.file_type().is_symlink() {
                    return Err(format!(
                        "target_dir_symlink_refused: {} is a symbolic link",
                        existing_p.display()
                    ));
                }
                if emeta.is_dir() {
                    return Err(format!(
                        "import_directory_collision: {vault_rel_path:?} collides with an existing folder in Vault"
                    ));
                }
                match options.conflict_policy {
                    DeliverableConflictPolicy::Fail => {
                        conflicts.push(vault_rel_path.clone());
                        continue;
                    }
                    DeliverableConflictPolicy::Skip => {
                        skipped_files.push(SkippedDeliverableFile {
                            name: item.name.clone(),
                            reason: format!("Already exists at {vault_rel_path} (skipped)"),
                        });
                        continue;
                    }
                    DeliverableConflictPolicy::Overwrite => {
                        overwrite_existing_path = Some(existing_p);
                    }
                }
            }
        }

        planned_writes.push(PlannedDeliverableWrite {
            rel_in_target,
            verified_bytes: bytes,
            overwrite_existing_path,
        });
    }

    if !conflicts.is_empty() {
        return Err(format!("import_name_collision: {}", conflicts.join("|")));
    }

    if planned_writes.is_empty() {
        if !skipped_files.is_empty() {
            return Ok(DeliverableImportReceipt {
                job_id: job_id.to_owned(),
                vault_directory: dest_rel,
                imported_files: Vec::new(),
                commit_oid: None,
                skipped_files,
                overwritten_files: Vec::new(),
            });
        }
        return Err("import_empty: no staged deliverables to import".into());
    }

    // Materialize destination directory chain (`O_NOFOLLOW`), recording every directory level so
    // `.meta.yaml` `collection` entries stay complete from `vault_home` downward (`AC-17`).
    let mut collection_dir_records: Vec<(PathBuf, String, String)> = Vec::new();
    let mut target_dir = vault_home.to_path_buf();
    let mut acc_dest_rel = String::new();
    if !dest_rel.is_empty() {
        for seg in dest_rel.split('/') {
            let parent_before = target_dir.clone();
            let actual_child_name = if let Some((existing_name, existing_p, _)) =
                find_existing_portable_child(&parent_before, seg)?
            {
                verify_existing_real_dir_nofollow(&existing_p)?;
                target_dir = existing_p;
                existing_name
            } else {
                target_dir.push(seg);
                ensure_real_dir_nofollow(&target_dir)?;
                seg.to_owned()
            };
            if !acc_dest_rel.is_empty() {
                acc_dest_rel.push('/');
            }
            acc_dest_rel.push_str(&actual_child_name);
            collection_dir_records.push((parent_before, actual_child_name, acc_dest_rel.clone()));
        }
    }

    let mut imported_rel_paths = Vec::new();
    let mut overwritten_files = Vec::new();
    let mut imported_meta_records: Vec<(PathBuf, String, String, Vec<u8>)> = Vec::new();

    for (write_idx, plan) in planned_writes.into_iter().enumerate() {
        let rel_segs: Vec<&str> = plan.rel_in_target.split('/').collect();
        let mut cur_target_dir = target_dir.clone();
        let mut cur_vault_dir_rel = acc_dest_rel.clone();
        for dir_seg in &rel_segs[..rel_segs.len().saturating_sub(1)] {
            let parent_before = cur_target_dir.clone();
            let actual_child = if let Some((existing_name, existing_p, _)) =
                find_existing_portable_child(&parent_before, dir_seg)?
            {
                verify_existing_real_dir_nofollow(&existing_p)?;
                cur_target_dir = existing_p;
                existing_name
            } else {
                cur_target_dir.push(dir_seg);
                ensure_real_dir_nofollow(&cur_target_dir)?;
                (*dir_seg).to_owned()
            };
            if !cur_vault_dir_rel.is_empty() {
                cur_vault_dir_rel.push('/');
            }
            cur_vault_dir_rel.push_str(&actual_child);
            if !collection_dir_records
                .iter()
                .any(|(_, _, r)| r == &cur_vault_dir_rel)
            {
                collection_dir_records.push((
                    parent_before,
                    actual_child,
                    cur_vault_dir_rel.clone(),
                ));
            }
        }

        let requested_leaf = rel_segs.last().copied().unwrap_or(&plan.rel_in_target);
        let (final_leaf_name, final_dst_path, is_overwrite) =
            if let Some(existing_p) = &plan.overwrite_existing_path {
                let existing_name = existing_p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(requested_leaf)
                    .to_owned();
                (existing_name, existing_p.clone(), true)
            } else {
                (
                    requested_leaf.to_owned(),
                    cur_target_dir.join(requested_leaf),
                    false,
                )
            };
        let final_vault_rel = if cur_vault_dir_rel.is_empty() {
            final_leaf_name.clone()
        } else {
            format!("{cur_vault_dir_rel}/{final_leaf_name}")
        };

        let mut bytes = plan.verified_bytes;
        if let Some(m) = maintainer {
            if cap_fs::meta_schema::is_markdown_name(&final_leaf_name)
                && bytes.len() <= 4 * 1024 * 1024
                && std::str::from_utf8(&bytes).is_ok()
            {
                let previous_fm = if is_overwrite {
                    open_regular_nofollow_ro(&final_dst_path)
                        .ok()
                        .and_then(|mut f| {
                            let mut old = Vec::new();
                            f.read_to_end(&mut old).ok().map(|_| old)
                        })
                        .and_then(|old| {
                            cap_fs::parse_frontmatter(&old)
                                .ok()
                                .flatten()
                                .map(|(doc, _)| doc)
                        })
                } else {
                    None
                };
                let existing_parent_meta = if is_overwrite {
                    m.load(&cur_target_dir).await.ok().flatten()
                } else {
                    None
                };
                let existing_entry_meta = existing_parent_meta
                    .as_ref()
                    .and_then(|mf| mf.entries.get(&final_leaf_name));

                let schema = m.schema();
                let mut ids = cap_fs::UlidIdSource;
                if let Ok(normalized) = cap_fs::normalize_imported_markdown_frontmatter(
                    &final_leaf_name,
                    &bytes,
                    previous_fm.as_ref(),
                    existing_entry_meta,
                    &schema,
                    &mut ids,
                    chrono::Utc::now(),
                ) {
                    bytes = normalized;
                }
            }
        }

        if is_overwrite {
            // Re-verify target is still a regular non-symlink file right before atomic replace.
            let emeta = fs::symlink_metadata(&final_dst_path).map_err(|e| e.to_string())?;
            if emeta.file_type().is_symlink() || emeta.is_dir() {
                return Err(format!(
                    "target_dir_symlink_refused: {} changed before overwrite",
                    final_dst_path.display()
                ));
            }
            let tmp_name = format!(
                ".~advance-cimp-{}-{}-{write_idx}",
                std::process::id(),
                job_id
            );
            let tmp_path = cur_target_dir.join(tmp_name);
            let _ = fs::remove_file(&tmp_path);
            let mut tmp_f = create_regular_nofollow_0644(&tmp_path, 0o644)?;
            if let Err(e) = tmp_f.write_all(&bytes).and_then(|_| tmp_f.flush()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e.to_string());
            }
            drop(tmp_f);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644));
            }
            apply_macos_quarantine(&tmp_path);
            if let Err(e) = fs::rename(&tmp_path, &final_dst_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("overwrite {}: {e}", final_dst_path.display()));
            }
            overwritten_files.push(final_vault_rel.clone());
        } else {
            let mut dst = create_regular_nofollow_0644(&final_dst_path, 0o644)?;
            dst.write_all(&bytes).map_err(|e| e.to_string())?;
            dst.flush().map_err(|e| e.to_string())?;
            drop(dst);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&final_dst_path, fs::Permissions::from_mode(0o644))
                    .map_err(|e| e.to_string())?;
            }
            apply_macos_quarantine(&final_dst_path);
        }

        let head_for_meta = if bytes.len() <= cap_fs::MAX_FRONTMATTER_BLOCK_BYTES + 4096 {
            bytes
        } else {
            bytes[..cap_fs::MAX_FRONTMATTER_BLOCK_BYTES + 4096].to_vec()
        };
        imported_meta_records.push((
            cur_target_dir,
            final_vault_rel.clone(),
            final_leaf_name,
            head_for_meta,
        ));
        imported_rel_paths.push(final_vault_rel);
    }

    let mut git_commit_paths = imported_rel_paths.clone();
    let mut pending_enrichment_paths = Vec::new();
    let mut synced_collection_rels = Vec::new();
    if let Some(m) = maintainer {
        let sidecars = sync_contractor_import_meta(
            m,
            vault_home,
            &collection_dir_records,
            &imported_meta_records,
            &mut synced_collection_rels,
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
        for dir_rel in &synced_collection_rels {
            m.notify_record_change(cap_fs::RecordChange {
                index_agent: "",
                index_path: dir_rel,
                event_agent: "contractor",
                op: "contractor_import",
            })
            .await;
        }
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
        vault_directory: acc_dest_rel,
        imported_files: imported_rel_paths,
        commit_oid,
        skipped_files,
        overwritten_files,
    })
}

async fn sync_contractor_import_meta(
    m: &Arc<cap_fs::MetaMaintainer>,
    vault_home: &Path,
    collection_dirs: &[(PathBuf, String, String)],
    imported_files: &[(PathBuf, String, String, Vec<u8>)],
    synced_collection_rels: &mut Vec<String>,
    pending_enrichment_paths: &mut Vec<String>,
) -> Vec<String> {
    let _guard = m.acquire().await;
    let mut touched_dirs: Vec<PathBuf> = Vec::new();
    let push_touched = |dirs: &mut Vec<PathBuf>, dir: PathBuf| {
        if !dirs.iter().any(|d| d == &dir) {
            dirs.push(dir);
        }
    };

    for (parent_dir, child_dir_name, dir_rel) in collection_dirs {
        if let Ok(pre) = m.load(parent_dir).await {
            let already_ok = pre
                .as_ref()
                .and_then(|mf| mf.entries.get(child_dir_name))
                .is_some_and(|e| {
                    e.id.as_deref().is_some_and(cap_fs::is_valid_entity_id_str)
                        && e.r#type == "collection"
                });
            if !already_ok {
                if let Ok((mut next, _)) = m.add_entry_for_write(pre, child_dir_name, &[]) {
                    if let Some(entry) = next.entries.get_mut(child_dir_name) {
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
                    if m.write(parent_dir, &next).await.is_ok() {
                        push_touched(&mut touched_dirs, parent_dir.clone());
                        if !synced_collection_rels.contains(dir_rel) {
                            synced_collection_rels.push(dir_rel.clone());
                        }
                    }
                }
            }
        }
        // Also ensure every materialized subdirectory has its own `.meta.yaml` root scope (`AC-17`).
        let child_abs = parent_dir.join(child_dir_name);
        if let Ok(None) = m.load(&child_abs).await {
            let default_meta = m.build_default_meta(child_dir_name);
            if m.write(&child_abs, &default_meta).await.is_ok() {
                push_touched(&mut touched_dirs, child_abs);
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
