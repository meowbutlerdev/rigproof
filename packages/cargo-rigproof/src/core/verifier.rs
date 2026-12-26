//! Workspace integrity verification: SHA-256 hashes, HMAC, and untracked Cargo hook files.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use crate::config::{load_config, RigproofCargoConfig, UNTRACKED_HOOK_PATTERNS};
use crate::crypto::sha256_file;
use crate::core::manifest::{
    load_manifest, match_glob, resolve_manifest_path, resolve_secret_key, verify_manifest_hmac,
    walk_workspace_files, ManifestError,
};
use crate::models::{Manifest, TamperViolation, VerificationResult};

pub fn verify_sealed_files(
    project_root: &Path,
    manifest: &Manifest,
    post_run: bool,
) -> Vec<TamperViolation> {
    let mut violations = Vec::new();
    let mut sealed_paths = HashSet::new();

    let real_root = std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());

    for entry in &manifest.files {
        sealed_paths.insert(entry.path.clone());
        let target = project_root.join(&entry.path);
        if !target.is_file() {
            violations.push(TamperViolation {
                code: if post_run {
                    "TAMPER_RUNTIME_MUTATION"
                } else {
                    "TAMPER_FILE_DELETED"
                }
                .to_string(),
                message: format!("Sealed file missing or deleted: {}", entry.path),
                path: Some(entry.path.clone()),
                detail: Some(format!(
                    "Expected SHA-256 {}... ({} bytes).",
                    &entry.sha256[..entry.sha256.len().min(16)],
                    entry.size
                )),
                recovery_command: Some(format!("git checkout -- {}", entry.path)),
            });
            continue;
        }

        let inside_workspace = std::fs::canonicalize(&target)
            .map(|real_target| real_target.starts_with(&real_root))
            .unwrap_or(false);
        if !inside_workspace {
            violations.push(TamperViolation {
                code: if post_run {
                    "TAMPER_RUNTIME_MUTATION"
                } else {
                    "TAMPER_FILE_MODIFIED"
                }
                .to_string(),
                message: format!("Sealed path resolves outside workspace: {}", entry.path),
                path: Some(entry.path.clone()),
                detail: Some("Symlink escape or path traversal detected.".to_string()),
                recovery_command: Some(format!("git checkout -- {}", entry.path)),
            });
            continue;
        }

        match sha256_file(&target) {
            Ok((size, sha256)) if sha256 != entry.sha256 => {
                violations.push(TamperViolation {
                    code: if post_run {
                        "TAMPER_RUNTIME_MUTATION"
                    } else {
                        "TAMPER_FILE_MODIFIED"
                    }
                    .to_string(),
                    message: format!(
                        "Sealed file modified {}: {}",
                        if post_run {
                            "during test execution"
                        } else {
                            "against sealed manifest"
                        },
                        entry.path
                    ),
                    path: Some(entry.path.clone()),
                    detail: Some(format!(
                        "expected sha256={}... ({}B), actual sha256={}... ({}B)",
                        &entry.sha256[..entry.sha256.len().min(16)],
                        entry.size,
                        &sha256[..sha256.len().min(16)],
                        size
                    )),
                    recovery_command: Some(format!("git checkout -- {}", entry.path)),
                });
            }
            Err(err) => {
                violations.push(TamperViolation {
                    code: if post_run {
                        "TAMPER_RUNTIME_MUTATION"
                    } else {
                        "TAMPER_FILE_MODIFIED"
                    }
                    .to_string(),
                    message: format!("Failed to read sealed file {}: {err}", entry.path),
                    path: Some(entry.path.clone()),
                    detail: Some(err.to_string()),
                    recovery_command: Some(format!("git checkout -- {}", entry.path)),
                });
            }
            _ => {}
        }
    }

    for (rel, _) in walk_workspace_files(project_root, &manifest.exclude_patterns) {
        if sealed_paths.contains(&rel) {
            continue;
        }
        if UNTRACKED_HOOK_PATTERNS
            .iter()
            .any(|pat| match_glob(&rel, pat))
        {
            violations.push(TamperViolation {
                code: "TAMPER_UNTRACKED_HOOK".to_string(),
                message: format!("Untracked Cargo hook/config file detected: {rel}"),
                path: Some(rel.clone()),
                detail: Some(
                    "Untracked build.rs, .cargo/config.toml, or rust-toolchain files can hijack compilation or tests."
                        .to_string(),
                ),
                recovery_command: Some(format!("rm -f {rel}")),
            });
        }
    }

    violations
}

pub fn verify_workspace(
    project_root: &Path,
    manifest_opt: Option<&Path>,
    key_file: Option<&Path>,
    env: &BTreeMap<String, String>,
    config: Option<&RigproofCargoConfig>,
    post_run: bool,
) -> Result<(VerificationResult, Option<Manifest>), ManifestError> {
    let owned_cfg;
    let cfg = match config {
        Some(c) => c,
        None => {
            owned_cfg = load_config(project_root);
            &owned_cfg
        }
    };
    let resolved_path = resolve_manifest_path(project_root, manifest_opt, Some(cfg));
    let resolved_str = resolved_path.to_string_lossy().to_string();

    let (manifest, manifest_sha256) = match load_manifest(&resolved_path) {
        Ok(loaded) => loaded,
        Err(ManifestError::NotFound(p)) => return Err(ManifestError::NotFound(p)),
        Err(err) => {
            return Ok((
                VerificationResult {
                    ok: false,
                    manifest_path: resolved_str.clone(),
                    manifest_sha256: None,
                    checked_files: 0,
                    violations: vec![TamperViolation {
                        code: "TAMPER_MANIFEST_CORRUPT".to_string(),
                        message: format!("Manifest file is corrupted or invalid: {resolved_str}"),
                        path: Some(resolved_str.clone()),
                        detail: Some(err.to_string()),
                        recovery_command: Some(format!("git checkout -- {resolved_str}")),
                    }],
                },
                None,
            ));
        }
    };

    let mut violations = Vec::new();
    let secret_key = resolve_secret_key(key_file, env)?;

    match (secret_key, &manifest.hmac_sha256) {
        (Some(key), Some(_)) => {
            if !verify_manifest_hmac(&manifest, &key) {
                violations.push(TamperViolation {
                    code: "TAMPER_HMAC_INVALID".to_string(),
                    message: "Manifest HMAC-SHA256 signature verification failed.".to_string(),
                    path: Some(resolved_str.clone()),
                    detail: Some(
                        "Manifest was modified or signed with a different key.".to_string(),
                    ),
                    recovery_command: Some(format!("git checkout -- {resolved_str}")),
                });
            }
        }
        (Some(_), None) => {
            violations.push(TamperViolation {
                code: "TAMPER_HMAC_MISSING".to_string(),
                message: "Secret key is configured, but manifest has no HMAC-SHA256 signature."
                    .to_string(),
                path: Some(resolved_str.clone()),
                detail: Some(
                    "Unsigned manifest rejected when HMAC verification key is active.".to_string(),
                ),
                recovery_command: Some(
                    "Re-seal with a valid secret key from a trusted environment.".to_string(),
                ),
            });
        }
        (None, Some(_)) => {
            violations.push(TamperViolation {
                code: "TAMPER_HMAC_KEY_REQUIRED".to_string(),
                message:
                    "Manifest is HMAC-signed, but no secret key was provided for verification."
                        .to_string(),
                path: Some(resolved_str.clone()),
                detail: Some(
                    "Set RIGPROOF_SECRET_KEY or pass --key-file to verify signed manifests."
                        .to_string(),
                ),
                recovery_command: Some(
                    "Export RIGPROOF_SECRET_KEY and re-run `cargo rigproof verify`.".to_string(),
                ),
            });
        }
        (None, None) => {}
    }

    violations.extend(verify_sealed_files(project_root, &manifest, post_run));

    let checked_files = manifest.files.len();
    Ok((
        VerificationResult {
            ok: violations.is_empty(),
            manifest_path: resolved_str,
            manifest_sha256: Some(manifest_sha256),
            checked_files,
            violations,
        },
        Some(manifest),
    ))
}
