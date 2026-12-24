//! Manifest discovery, canonical HMAC signing, `cargo test -- --list` collection, and reseal lock.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::{load_config, RigproofCargoConfig};
use crate::core::sanitizer::FORBIDDEN_ENV_VARS;
use crate::crypto::{hmac_sha256_hex, sha256_bytes, sha256_file, timing_safe_eq_hex, utc_now_iso};
use crate::json::parse_json;
use crate::models::{Manifest, SealedFileEntry, TamperViolation};

pub const SECRET_KEY_ENV: &str = "RIGPROOF_SECRET_KEY";
pub const AGENT_MODE_ENV: &str = "RIGPROOF_AGENT_MODE";

const PRUNED_DIRS: &[&str] = &[".git", "target", ".rigproof"];

#[derive(Debug, Clone)]
pub enum ManifestError {
    NotFound(String),
    ResealForbidden(TamperViolation),
    Collection(String),
    Io(String),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManifestError::NotFound(p) => write!(f, "Manifest not found: {p}"),
            ManifestError::ResealForbidden(v) => write!(f, "{}", v.message),
            ManifestError::Collection(msg) => write!(f, "{msg}"),
            ManifestError::Io(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for ManifestError {}

/// Glob matching supporting `*` (non-slash), `**/` (zero or more dirs), `**`, and `?`.
pub fn match_glob(rel_posix: &str, pattern: &str) -> bool {
    let text = rel_posix.replace('\\', "/");
    let text = text.strip_prefix("./").unwrap_or(&text);
    let pat = pattern.replace('\\', "/");
    let pat = pat.strip_prefix("./").unwrap_or(&pat);
    glob_match_bytes(text.as_bytes(), pat.as_bytes())
}

fn glob_match_bytes(text: &[u8], pat: &[u8]) -> bool {
    if pat.is_empty() {
        return text.is_empty();
    }
    if pat.starts_with(b"**/") {
        let rest = &pat[3..];
        if glob_match_bytes(text, rest) {
            return true;
        }
        for i in 0..text.len() {
            if text[i] == b'/' && glob_match_bytes(&text[i + 1..], rest) {
                return true;
            }
        }
        return false;
    }
    if pat.starts_with(b"**") {
        let rest = &pat[2..];
        for i in 0..=text.len() {
            if glob_match_bytes(&text[i..], rest) {
                return true;
            }
        }
        return false;
    }
    if pat[0] == b'*' {
        let rest = &pat[1..];
        for i in 0..=text.len() {
            if i > 0 && text[i - 1] == b'/' {
                break;
            }
            if glob_match_bytes(&text[i..], rest) {
                return true;
            }
        }
        return false;
    }
    if pat[0] == b'?' {
        if text.is_empty() || text[0] == b'/' {
            return false;
        }
        return glob_match_bytes(&text[1..], &pat[1..]);
    }
    if !text.is_empty() && text[0] == pat[0] {
        return glob_match_bytes(&text[1..], &pat[1..]);
    }
    false
}

pub fn walk_workspace_files(
    project_root: &Path,
    exclude_patterns: &[String],
) -> Vec<(String, PathBuf)> {
    let root = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let mut out = Vec::new();
    visit_dir(&root, &root, exclude_patterns, &mut out);
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn visit_dir(
    root: &Path,
    dir: &Path,
    exclude_patterns: &[String],
    out: &mut Vec<(String, PathBuf)>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = read_dir.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let full = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = full
            .strip_prefix(root)
            .unwrap_or(&full)
            .to_string_lossy()
            .replace('\\', "/");

        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            if PRUNED_DIRS.contains(&name.as_str()) {
                continue;
            }
            if exclude_patterns
                .iter()
                .any(|p| match_glob(&rel, p) || match_glob(&format!("{rel}/x"), p))
            {
                continue;
            }
            visit_dir(root, &full, exclude_patterns, out);
        } else if ft.is_file() {
            if exclude_patterns.iter().any(|p| match_glob(&rel, p)) {
                continue;
            }
            out.push((rel, full));
        }
    }
}

pub fn discover_protected_files(
    project_root: &Path,
    config: Option<&RigproofCargoConfig>,
) -> Result<Vec<SealedFileEntry>, ManifestError> {
    let owned_cfg;
    let cfg = match config {
        Some(c) => c,
        None => {
            owned_cfg = load_config(project_root);
            &owned_cfg
        }
    };
    let patterns = cfg.all_protected_patterns();
    let mut entries = Vec::new();
    for (rel, full) in walk_workspace_files(project_root, &cfg.exclude_patterns) {
        if patterns.iter().any(|p| match_glob(&rel, p)) {
            let (size, sha256) =
                sha256_file(&full).map_err(|e| ManifestError::Io(e.to_string()))?;
            entries.push(SealedFileEntry {
                path: rel,
                size,
                sha256,
            });
        }
    }
    Ok(entries)
}

pub fn canonical_manifest_payload(manifest: &Manifest) -> Vec<u8> {
    manifest.to_json(false).to_canonical_bytes()
}

pub fn compute_manifest_hmac(manifest: &Manifest, secret_key: &[u8]) -> String {
    hmac_sha256_hex(secret_key, &canonical_manifest_payload(manifest))
}

pub fn verify_manifest_hmac(manifest: &Manifest, secret_key: &[u8]) -> bool {
    let Some(sig) = &manifest.hmac_sha256 else {
        return false;
    };
    let expected = compute_manifest_hmac(manifest, secret_key);
    timing_safe_eq_hex(sig, &expected)
}

pub fn is_agent_mode(env: &BTreeMap<String, String>) -> bool {
    env.get(AGENT_MODE_ENV)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

pub fn resolve_secret_key(
    key_file: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Result<Option<Vec<u8>>, ManifestError> {
    if let Some(kf) = key_file {
        let raw = fs::read_to_string(kf)
            .map_err(|e| ManifestError::Io(format!("Failed to read key file: {e}")))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ManifestError::Io(format!(
                "Key file is empty: {}",
                kf.display()
            )));
        }
        return Ok(Some(trimmed.as_bytes().to_vec()));
    }
    Ok(env
        .get(SECRET_KEY_ENV)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec()))
}

pub fn resolve_manifest_path(
    project_root: &Path,
    manifest_opt: Option<&Path>,
    config: Option<&RigproofCargoConfig>,
) -> PathBuf {
    if let Some(mp) = manifest_opt {
        if mp.is_absolute() {
            return mp.to_path_buf();
        }
        return project_root.join(mp);
    }
    let owned_cfg;
    let cfg = match config {
        Some(c) => c,
        None => {
            owned_cfg = load_config(project_root);
            &owned_cfg
        }
    };
    project_root.join(&cfg.manifest_path)
}

pub fn check_reseal_allowed(
    project_root: &Path,
    manifest_path: &Path,
    env: &BTreeMap<String, String>,
) -> Result<(), ManifestError> {
    let manifest_str = manifest_path.to_string_lossy().to_string();

    if is_agent_mode(env) {
        return Err(ManifestError::ResealForbidden(TamperViolation {
            code: "TAMPER_RESEAL_FORBIDDEN".to_string(),
            message: "Re-sealing is forbidden while RIGPROOF_AGENT_MODE is enabled.".to_string(),
            path: Some(manifest_str),
            detail: Some(
                "Coding agents must not regenerate or overwrite the seal manifest.".to_string(),
            ),
            recovery_command: Some(
                "Fix implementation code instead of re-sealing tests.".to_string(),
            ),
        }));
    }

    let root_canon = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let manifest_abs = if manifest_path.is_absolute() {
        manifest_path.to_path_buf()
    } else {
        root_canon.join(manifest_path)
    };
    let manifest_check = manifest_abs
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .map(|p| {
            manifest_abs
                .file_name()
                .map(|n| p.join(n))
                .unwrap_or(manifest_abs.clone())
        })
        .unwrap_or(manifest_abs.clone());

    if !manifest_check.starts_with(&root_canon) {
        return Err(ManifestError::ResealForbidden(TamperViolation {
            code: "TAMPER_RESEAL_FORBIDDEN".to_string(),
            message: format!(
                "Re-sealing external manifest path outside workspace is forbidden: {manifest_str}"
            ),
            path: Some(manifest_str),
            detail: Some("External manifests are treated as read-only trust anchors.".to_string()),
            recovery_command: Some(
                "Run `cargo rigproof verify` or `cargo rigproof run` against this manifest."
                    .to_string(),
            ),
        }));
    }

    if manifest_path.exists() {
        if let Ok(meta) = fs::metadata(manifest_path) {
            if meta.permissions().readonly() {
                return Err(ManifestError::ResealForbidden(TamperViolation {
                    code: "TAMPER_RESEAL_FORBIDDEN".to_string(),
                    message: format!("Re-sealing read-only manifest is forbidden: {manifest_str}"),
                    path: Some(manifest_str),
                    detail: Some("Manifest file is read-only.".to_string()),
                    recovery_command: Some(
                        "Do not attempt to overwrite a read-only seal manifest.".to_string(),
                    ),
                }));
            }
        }
    }

    Ok(())
}

/// Parse a `Running ...` line from `cargo test` stderr/stdout into a canonical target label.
/// Examples:
///   `Running unittests src/lib.rs (target/debug/deps/demo-abc123)` -> `src/lib.rs`
///   `Running tests/calc_test.rs (target/debug/deps/calc_test-def456)` -> `tests/calc_test.rs`
pub fn parse_running_target(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("Doc-tests ") {
        let name = rest.trim();
        if !name.is_empty() {
            return Some(format!("doctests::{name}"));
        }
    }
    let rest = trimmed.strip_prefix("Running ")?;
    let before_paren = rest.split(" (").next()?.trim();
    let target = before_paren
        .strip_prefix("unittests ")
        .unwrap_or(before_paren)
        .trim();
    if target.is_empty() {
        None
    } else {
        Some(target.replace('\\', "/"))
    }
}

fn parse_cargo_list_output(combined: &str) -> Vec<String> {
    let mut current_target = String::from("cargo");
    let mut nodeids = BTreeSet::new();

    for line in combined.lines() {
        if let Some(target) = parse_running_target(line) {
            current_target = target;
            continue;
        }
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_suffix(": test") {
            let name = name.trim();
            if !name.is_empty() {
                nodeids.insert(format!("{current_target}::{name}"));
            }
        }
    }
    nodeids.into_iter().collect()
}

fn run_cargo_list(
    project_root: &Path,
    extra_libtest_args: &[&str],
    cargo_bin: &str,
    env: &BTreeMap<String, String>,
) -> Result<Vec<String>, ManifestError> {
    let mut cmd = Command::new(cargo_bin);
    cmd.current_dir(project_root)
        .arg("test")
        .arg("--")
        .arg("--list");
    for arg in extra_libtest_args {
        cmd.arg(arg);
    }
    cmd.env_clear();
    for (k, v) in env {
        if !FORBIDDEN_ENV_VARS.contains(&k.as_str()) {
            cmd.env(k, v);
        }
    }

    let output = cmd.output().map_err(|e| {
        ManifestError::Collection(format!("Failed to spawn `{cargo_bin} test -- --list`: {e}"))
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let snippet: String = format!("{stderr}\n{stdout}")
            .trim()
            .chars()
            .take(1000)
            .collect();
        return Err(ManifestError::Collection(format!(
            "cargo test -- --list failed (exit {:?}): {snippet}",
            output.status.code()
        )));
    }

    // Note: Cargo prints `Running ...` on stderr and libtest prints `<name>: test` on stdout.
    // Run per-target or parse combined output; when only stdout/stderr are separate, match
    // targets cleanly by running with stderr merged or parsing single/multi targets.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Extract targets from stderr in order.
    let targets: Vec<String> = stderr.lines().filter_map(parse_running_target).collect();

    // Split stdout into blocks per binary (each binary prints `N tests, M benchmarks` at the end
    // or separates blocks). When `targets.len() == 1`, all tests belong to `targets[0]`.
    let mut blocks: Vec<Vec<String>> = Vec::new();
    let mut current_block: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_suffix(": test") {
            let name = name.trim();
            if !name.is_empty() {
                current_block.push(name.to_string());
            }
        } else if (trimmed.contains(" test,") || trimmed.contains(" tests,"))
            && (trimmed.ends_with(" benchmark") || trimmed.ends_with(" benchmarks"))
        {
            blocks.push(std::mem::take(&mut current_block));
        }
    }
    if !current_block.is_empty() {
        blocks.push(current_block);
    }

    if !targets.is_empty() && targets.len() == blocks.len() {
        let mut out = BTreeSet::new();
        for (target, names) in targets.iter().zip(blocks.iter()) {
            for name in names {
                out.insert(format!("{target}::{name}"));
            }
        }
        return Ok(out.into_iter().collect());
    }

    // Fallback: combined parse or single target.
    if targets.len() == 1 {
        let mut out = BTreeSet::new();
        for line in stdout.lines() {
            if let Some(name) = line.trim().strip_suffix(": test") {
                out.insert(format!("{}::{}", targets[0], name.trim()));
            }
        }
        return Ok(out.into_iter().collect());
    }

    Ok(parse_cargo_list_output(&format!("{stderr}\n{stdout}")))
}

pub fn collect_expected_nodeids(
    project_root: &Path,
    cargo_bin: Option<&str>,
    env: &BTreeMap<String, String>,
) -> Result<(Vec<String>, Vec<String>), ManifestError> {
    let bin = cargo_bin.unwrap_or("cargo");
    let all_tests = run_cargo_list(project_root, &[], bin, env)?;
    let ignored_tests = run_cargo_list(project_root, &["--ignored"], bin, env)?;
    Ok((all_tests, ignored_tests))
}

pub fn build_manifest(
    project_root: &Path,
    config: Option<&RigproofCargoConfig>,
    secret_key: Option<&[u8]>,
    expected_override: Option<(Vec<String>, Vec<String>)>,
    cargo_bin: Option<&str>,
    env: &BTreeMap<String, String>,
) -> Result<Manifest, ManifestError> {
    let owned_cfg;
    let cfg = match config {
        Some(c) => c,
        None => {
            owned_cfg = load_config(project_root);
            &owned_cfg
        }
    };

    let files = discover_protected_files(project_root, Some(cfg))?;
    let (mut expected_nodeids, mut baseline_skipped_nodeids) = match expected_override {
        Some(pair) => pair,
        None => collect_expected_nodeids(project_root, cargo_bin, env)?,
    };
    expected_nodeids.sort();
    expected_nodeids.dedup();
    baseline_skipped_nodeids.sort();
    baseline_skipped_nodeids.dedup();

    let mut manifest = Manifest {
        version: "1.0".to_string(),
        created_at_utc: utc_now_iso(),
        protected_patterns: cfg.all_protected_patterns(),
        exclude_patterns: cfg.exclude_patterns.clone(),
        files,
        expected_test_count: expected_nodeids.len(),
        expected_nodeids,
        baseline_skipped_nodeids,
        hmac_sha256: None,
    };

    if let Some(key) = secret_key {
        manifest.hmac_sha256 = Some(compute_manifest_hmac(&manifest, key));
    }

    Ok(manifest)
}

pub fn save_manifest(manifest: &Manifest, manifest_path: &Path) -> Result<String, ManifestError> {
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| ManifestError::Io(e.to_string()))?;
    }
    let raw = format!("{}\n", manifest.to_json(true).to_pretty_string());
    let tmp = manifest_path.with_extension("json.tmp");
    fs::write(&tmp, raw.as_bytes()).map_err(|e| ManifestError::Io(e.to_string()))?;
    fs::rename(&tmp, manifest_path).map_err(|e| ManifestError::Io(e.to_string()))?;
    Ok(sha256_bytes(raw.as_bytes()))
}

pub fn load_manifest(manifest_path: &Path) -> Result<(Manifest, String), ManifestError> {
    if !manifest_path.exists() {
        return Err(ManifestError::NotFound(
            manifest_path.to_string_lossy().to_string(),
        ));
    }
    let raw = fs::read(manifest_path).map_err(|e| ManifestError::Io(e.to_string()))?;
    let text = String::from_utf8(raw.clone())
        .map_err(|e| ManifestError::Io(format!("Invalid UTF-8 in manifest: {e}")))?;
    let parsed = parse_json(&text).map_err(|e| ManifestError::Io(e.to_string()))?;
    let manifest = Manifest::from_json(&parsed).map_err(ManifestError::Io)?;
    Ok((manifest, sha256_bytes(&raw)))
}

pub fn current_env_map() -> BTreeMap<String, String> {
    std::env::vars().collect()
}
