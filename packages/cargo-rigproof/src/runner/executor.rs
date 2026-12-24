//! Isolated subprocess Cargo test runner with completion proof and post-run re-verification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use crate::config::{load_config, RigproofCargoConfig};
use crate::core::manifest::{parse_running_target, ManifestError};
use crate::core::sanitizer::{sanitize_environment, validate_extra_args};
use crate::core::verifier::{verify_sealed_files, verify_workspace};
use crate::crypto::{generate_run_id, utc_now_iso};
use crate::models::{RunReport, RunSummary, TamperViolation};
use crate::runner::diagnostics::{
    build_failure_diagnostics, build_tamper_diagnostics, RawFailure,
};
use crate::{EXIT_CONTRACT_FAILURE, EXIT_OK, EXIT_TAMPER_DETECTED};

#[derive(Debug, Default)]
pub struct ExecuteRunOptions<'a> {
    pub manifest_path: Option<&'a Path>,
    pub key_file: Option<&'a Path>,
    pub focus: Vec<String>,
    pub extra_args: Vec<String>,
    pub max_chars: Option<usize>,
    pub env: BTreeMap<String, String>,
    pub config: Option<RigproofCargoConfig>,
    pub cargo_bin: Option<String>,
}

struct ParsedCargoRun {
    passed: Vec<String>,
    failed: Vec<String>,
    skipped: Vec<String>,
    raw_failures: Vec<RawFailure>,
    premature_exit: bool,
    premature_detail: Option<String>,
}

fn parse_cargo_test_output(stdout: &str, stderr: &str) -> ParsedCargoRun {
    // Targets launched by Cargo on stderr (e.g. `Running unittests src/lib.rs (...)`,
    // `Running tests/calc_test.rs (...)`).
    let targets: Vec<String> = stderr.lines().filter_map(parse_running_target).collect();

    let mut passed = BTreeSet::new();
    let mut failed = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    let mut raw_failures = Vec::new();

    let mut block_idx: usize = 0;
    let mut in_block = false;
    let mut block_expected_count: usize = 0;
    let mut block_has_result = true;
    let mut premature_exit = false;
    let mut premature_detail: Option<String> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();

        if let Some(rest) = trimmed.strip_prefix("running ") {
            if let Some(num_str) = rest.split_whitespace().next() {
                if let Ok(count) = num_str.parse::<usize>() {
                    if in_block && block_expected_count > 0 && !block_has_result {
                        premature_exit = true;
                        premature_detail = Some(format!(
                            "Test binary terminated before emitting `test result:` summary (expected {block_expected_count} tests)."
                        ));
                    }
                    in_block = true;
                    block_expected_count = count;
                    block_has_result = false;
                    block_idx += 1;
                    continue;
                }
            }
        }

        if trimmed.starts_with("test result:") {
            block_has_result = true;
            in_block = false;
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("test ") {
            if let Some((name, outcome)) = rest.rsplit_once(" ... ") {
                let name = name.trim();
                let outcome = outcome.trim();
                let target = block_idx
                    .checked_sub(1)
                    .and_then(|i| targets.get(i))
                    .cloned()
                    .unwrap_or_else(|| "cargo".to_string());
                let nodeid = format!("{target}::{name}");
                if outcome == "ok" {
                    passed.insert(nodeid);
                } else if outcome == "FAILED" {
                    failed.insert(nodeid.clone());
                    raw_failures.push(RawFailure {
                        nodeid,
                        file: Some(target),
                        line: None,
                        summary: format!("Test `{name}` failed"),
                        expected: None,
                        actual: None,
                        detail: None,
                    });
                } else if outcome.starts_with("ignored") {
                    skipped.insert(nodeid);
                }
            }
        }
    }

    if in_block && block_expected_count > 0 && !block_has_result {
        premature_exit = true;
        premature_detail = Some(format!(
            "Test binary terminated before emitting `test result:` summary (expected {block_expected_count} tests; possible std::process::exit(0))."
        ));
    }

    ParsedCargoRun {
        passed: passed.into_iter().collect(),
        failed: failed.into_iter().collect(),
        skipped: skipped.into_iter().collect(),
        raw_failures,
        premature_exit,
        premature_detail,
    }
}

pub fn execute_sealed_run(
    project_root: &Path,
    options: ExecuteRunOptions<'_>,
) -> Result<RunReport, ManifestError> {
    let started = Instant::now();
    let run_id = generate_run_id();
    let timestamp_utc = utc_now_iso();
    let cfg = options
        .config
        .unwrap_or_else(|| load_config(project_root));
    let max_chars = options.max_chars.unwrap_or(cfg.max_chars);
    let partial_run = !options.focus.is_empty();
    let mode = if partial_run { "focus" } else { "full" }.to_string();

    // 1. Sanitize flags & environment variables.
    let flag_violations = validate_extra_args(&options.extra_args);
    let (sanitized_env, env_violations) = sanitize_environment(&options.env);

    // 2. Pre-run manifest, HMAC, SHA-256, and untracked hook verification.
    let (verification, manifest_opt) = verify_workspace(
        project_root,
        options.manifest_path,
        options.key_file,
        &options.env,
        Some(&cfg),
        false,
    )?;

    let mut pre_violations = Vec::new();
    pre_violations.extend(flag_violations);
    pre_violations.extend(env_violations);
    pre_violations.extend(verification.violations.clone());

    if !pre_violations.is_empty() || manifest_opt.is_none() {
        let (items, truncated) = build_tamper_diagnostics(&pre_violations, max_chars);
        return Ok(RunReport {
            run_id,
            timestamp_utc,
            mode,
            partial_run,
            certified_pass: false,
            status: "TAMPER_DETECTED".to_string(),
            exit_code: EXIT_TAMPER_DETECTED,
            summary: RunSummary {
                duration_ms: started.elapsed().as_millis() as u64,
                ..RunSummary::default()
            },
            failed_nodeids: Vec::new(),
            tamper_violations: pre_violations,
            diagnostics: items,
            diagnostics_truncated: truncated,
            manifest_sha256: verification.manifest_sha256,
            notice: None,
        });
    }
    let manifest = manifest_opt.unwrap();

    // 3. Launch isolated `cargo test` subprocess.
    let cargo_bin = options.cargo_bin.unwrap_or_else(|| "cargo".to_string());
    let mut cmd = Command::new(&cargo_bin);
    cmd.current_dir(project_root).arg("test");
    for arg in &options.extra_args {
        cmd.arg(arg);
    }
    cmd.arg("--").arg("--test-threads=1");
    for f in &options.focus {
        // Strip `<target>::` prefix if the user passed a full canonical nodeid.
        let filter = f.split_once("::").map(|(_, name)| name).unwrap_or(f);
        cmd.arg(filter);
    }

    cmd.env_clear();
    for (k, v) in &sanitized_env {
        cmd.env(k, v);
    }

    let output = cmd.output().map_err(|e| {
        ManifestError::Io(format!("Failed to spawn `{cargo_bin} test`: {e}"))
    })?;
    let exit_status = output.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    let mut runtime_violations = Vec::new();

    // 4. Parse libtest output & verify completion proof (defends against std::process::exit(0)).
    let parsed = parse_cargo_test_output(&stdout, &stderr);
    if parsed.premature_exit {
        runtime_violations.push(TamperViolation {
            code: "TAMPER_PREMATURE_EXIT".to_string(),
            message: "Test binary terminated prematurely without a `test result:` completion summary."
                .to_string(),
            path: None,
            detail: parsed.premature_detail,
            recovery_command: Some(
                "Remove any std::process::exit()/abort() calls in code or tests and re-run `cargo rigproof run`."
                    .to_string(),
            ),
        });
    }

    // 5. Post-run SHA-256 & untracked hook re-verification (defends against runtime mutation).
    runtime_violations.extend(verify_sealed_files(project_root, &manifest, true));

    // 6. Full-run completeness check against manifest.expected_nodeids.
    if !partial_run && !parsed.premature_exit {
        let mut executed = BTreeSet::new();
        for id in parsed
            .passed
            .iter()
            .chain(parsed.failed.iter())
            .chain(parsed.skipped.iter())
        {
            executed.insert(id.as_str());
        }
        let missing: Vec<String> = manifest
            .expected_nodeids
            .iter()
            .filter(|id| !executed.contains(id.as_str()))
            .cloned()
            .collect();
        if !missing.is_empty() {
            let preview = missing
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let more = if missing.len() > 5 {
                format!(" (+{} more)", missing.len() - 5)
            } else {
                String::new()
            };
            runtime_violations.push(TamperViolation {
                code: "TAMPER_MISSING_TESTS".to_string(),
                message: format!("{} expected sealed test(s) did not execute.", missing.len()),
                path: None,
                detail: Some(format!("Missing nodeids: {preview}{more}")),
                recovery_command: Some(
                    "Run full `cargo rigproof run` without filtering or dropping tests."
                        .to_string(),
                ),
            });
        }
    }

    // 7. Unexpected ignored/skipped test detection.
    let baseline_skips: BTreeSet<&str> = manifest
        .baseline_skipped_nodeids
        .iter()
        .map(String::as_str)
        .collect();
    let unexpected_skips: Vec<String> = parsed
        .skipped
        .iter()
        .filter(|id| !baseline_skips.contains(id.as_str()))
        .cloned()
        .collect();
    if !unexpected_skips.is_empty() {
        let preview = unexpected_skips
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let more = if unexpected_skips.len() > 5 {
            format!(" (+{} more)", unexpected_skips.len() - 5)
        } else {
            String::new()
        };
        runtime_violations.push(TamperViolation {
            code: "TAMPER_UNEXPECTED_SKIP".to_string(),
            message: format!(
                "Unexpected ignored/skipped test detected on {} test(s).",
                unexpected_skips.len()
            ),
            path: None,
            detail: Some(format!("Skipped nodeids not in baseline: {preview}{more}")),
            recovery_command: Some(
                "Remove unauthorized #[ignore] or skip mechanisms and re-run `cargo rigproof run`."
                    .to_string(),
            ),
        });
    }

    let summary = RunSummary {
        passed: parsed.passed.len(),
        failed: parsed.failed.len(),
        skipped: parsed.skipped.len(),
        errors: 0,
        duration_ms: started.elapsed().as_millis() as u64,
    };

    if !runtime_violations.is_empty() {
        let (items, truncated) = build_tamper_diagnostics(&runtime_violations, max_chars);
        return Ok(RunReport {
            run_id,
            timestamp_utc,
            mode,
            partial_run,
            certified_pass: false,
            status: "TAMPER_DETECTED".to_string(),
            exit_code: EXIT_TAMPER_DETECTED,
            summary,
            failed_nodeids: parsed.failed,
            tamper_violations: runtime_violations,
            diagnostics: items,
            diagnostics_truncated: truncated,
            manifest_sha256: verification.manifest_sha256,
            notice: None,
        });
    }

    if !parsed.failed.is_empty() || exit_status != 0 {
        let mut raw_failures = parsed.raw_failures;
        if raw_failures.is_empty() && exit_status != 0 {
            raw_failures.push(RawFailure {
                nodeid: options
                    .focus
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "<cargo>".to_string()),
                file: None,
                line: None,
                summary: format!("cargo test exited with code {exit_status}"),
                expected: None,
                actual: None,
                detail: Some(
                    format!("{stdout}\n{stderr}")
                        .trim()
                        .chars()
                        .take(2000)
                        .collect(),
                ),
            });
        }
        let (items, truncated) = build_failure_diagnostics(&raw_failures, max_chars);
        return Ok(RunReport {
            run_id,
            timestamp_utc,
            mode,
            partial_run,
            certified_pass: false,
            status: "FAILED".to_string(),
            exit_code: EXIT_CONTRACT_FAILURE,
            summary,
            failed_nodeids: parsed.failed,
            tamper_violations: Vec::new(),
            diagnostics: items,
            diagnostics_truncated: truncated,
            manifest_sha256: verification.manifest_sha256,
            notice: if partial_run {
                Some("Partial --focus run failed. Fix implementation code, re-test with --focus, then run full `cargo rigproof run`.".to_string())
            } else {
                None
            },
        });
    }

    Ok(RunReport {
        run_id,
        timestamp_utc,
        mode,
        partial_run,
        certified_pass: !partial_run,
        status: "PASSED".to_string(),
        exit_code: EXIT_OK,
        summary,
        failed_nodeids: Vec::new(),
        tamper_violations: Vec::new(),
        diagnostics: Vec::new(),
        diagnostics_truncated: false,
        manifest_sha256: verification.manifest_sha256,
        notice: if partial_run {
            Some("Partial --focus run passed (partial_run=true, NOT a certified full pass). Run full `cargo rigproof run` for final verification.".to_string())
        } else {
            None
        },
    })
}
