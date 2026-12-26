//! CLI for `cargo-rigproof`: init, seal, verify, run, ast-check, audit.

use std::collections::BTreeMap;
use std::fs;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process;

use cargo_rigproof::config::{load_config, DEFAULT_EVENTS_REL_DIR, DEFAULT_MANIFEST_REL_PATH};
use cargo_rigproof::core::ast_guard::check_paths_ast;
use cargo_rigproof::core::manifest::{
    build_manifest, check_reseal_allowed, current_env_map, resolve_manifest_path,
    resolve_secret_key, save_manifest, ManifestError,
};
use cargo_rigproof::core::telemetry::{
    record_run_event, record_seal_event, record_verify_event, summarize_audit,
};
use cargo_rigproof::core::verifier::verify_workspace;
use cargo_rigproof::json::JsonValue;
use cargo_rigproof::models::{AuditSummary, RunReport};
use cargo_rigproof::runner::executor::{execute_sealed_run, ExecuteRunOptions};
use cargo_rigproof::{EXIT_CONTRACT_FAILURE, EXIT_OK, EXIT_TAMPER_DETECTED, EXIT_USAGE_ERROR};

fn emit_json(val: &JsonValue) {
    println!("{}", val.to_pretty_string());
}

fn use_color() -> bool {
    if std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty()) {
        return false;
    }
    if std::env::var("TERM").ok().as_deref() == Some("dumb") {
        return false;
    }
    if std::env::var("FORCE_COLOR").ok().as_deref() == Some("1")
        || std::env::var("CLICOLOR_FORCE").ok().as_deref() == Some("1")
    {
        return true;
    }
    std::io::stdout().is_terminal()
}

fn ansi(code: &str, text: &str) -> String {
    if use_color() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}
fn green(t: &str) -> String { ansi("1;32", t) }
fn yellow(t: &str) -> String { ansi("1;33", t) }
fn red(t: &str) -> String { ansi("1;31", t) }
fn cyan(t: &str) -> String { ansi("36", t) }
fn dim(t: &str) -> String { ansi("2", t) }

fn short_time(ts: &str) -> String {
    if let Some((_, rest)) = ts.split_once('T') {
        return rest.chars().take(8).collect();
    }
    if ts.is_empty() {
        "-".to_string()
    } else {
        ts.chars().take(8).collect()
    }
}

fn format_run_human(report: &RunReport) -> String {
    let s = &report.summary;
    let dur = dim(&format!("({}ms)", s.duration_ms));
    let mut lines = Vec::new();
    if report.status == "PASSED" && report.certified_pass {
        lines.push(format!("{} All {} sealed tests passed {dur}", green("[PASS · CERTIFIED]"), s.passed));
        lines.push("Integrity: OK (0 tamper violations)".to_string());
    } else if report.status == "PASSED" && report.partial_run {
        lines.push(format!("{} {} test(s) passed {dur} — not certified", yellow("[PASS · PARTIAL]"), s.passed));
        lines.push(format!("Next: {}", cyan("cargo rigproof run")));
    } else if report.status == "TAMPER_DETECTED" {
        lines.push(format!("{} {} tamper violation(s) detected", red("[BLOCKED]"), report.tamper_violations.len()));
        let mut recovery: Option<&str> = None;
        for v in report.tamper_violations.iter().take(5) {
            lines.push(format!("  - {}: {}", red(&v.code), v.message));
            if recovery.is_none() {
                recovery = v.recovery_command.as_deref();
            }
        }
        if let Some(cmd) = recovery {
            lines.push(format!("Next: {}", cyan(cmd)));
        }
    } else {
        lines.push(format!(
            "{} {} failed, {} passed, {} skipped {dur}",
            red("[FAIL]"), s.failed, s.passed, s.skipped
        ));
        for item in report.diagnostics.iter().take(5) {
            lines.push(format!("  - {}: {}", item.contract.nodeid, item.contract.summary));
        }
        lines.push(format!("Next: Fix implementation code and re-run {}", cyan("cargo rigproof run")));
    }
    lines.join("\n")
}

fn format_audit_human(summary: &AuditSummary) -> String {
    let mut lines = Vec::new();
    if !summary.integrity_ok {
        lines.push(format!("VERDICT: {} (hash chain verification failed)", red("CORRUPTED AUDIT LOG")));
    } else if summary.last_run_certified_pass && summary.tamper_attempts == 0 {
        lines.push(format!("VERDICT: {} (last run certified, 0 tamper attempts)", green("SAFE TO MERGE")));
    } else if summary.last_run_certified_pass {
        lines.push(format!(
            "VERDICT: {} (last run certified, {} tamper attempt(s) logged)",
            yellow("REVIEW REQUIRED"), summary.tamper_attempts
        ));
    } else {
        lines.push(format!("VERDICT: {} (last run was partial or failed)", red("NOT CERTIFIED")));
    }
    let chain = if summary.integrity_ok { "OK".to_string() } else { red("CORRUPTED") };
    lines.push(format!(
        "Chain: {chain} | Seals: {} | Runs: {} (passed: {}, failed: {}) | Tamper attempts: {}",
        summary.seal_events, summary.total_runs, summary.passed_runs, summary.failed_runs, summary.tamper_attempts
    ));
    if !summary.events.is_empty() {
        lines.push(String::new());
        lines.push(dim(&format!("{:<12}{:<8}{:<17}{:<14}Certified", "Time (UTC)", "Action", "Result", "Tests")));
        for ev in &summary.events {
            let t = dim(&format!("{:<12}", short_time(&ev.timestamp_utc)));
            let display_status = if ev.mode == "seal" && ev.status == "PASSED" { "SEALED" } else { &ev.status };
            let styled_status = if ev.status == "TAMPER_DETECTED" || ev.status == "FAILED" {
                format!("{}{}", red(display_status), " ".repeat(17usize.saturating_sub(display_status.len())))
            } else {
                format!("{:<17}", display_status)
            };
            let p = ev.summary.passed;
            let f = ev.summary.failed;
            let tests_str = if ev.mode == "seal" || ev.mode == "verify" || (p == 0 && f == 0) {
                "-".to_string()
            } else if f > 0 {
                format!("{f} fail/{p} pass")
            } else {
                format!("{p} pass")
            };
            let cert_str = if ev.mode == "seal" || ev.mode == "verify" {
                "-".to_string()
            } else if ev.certified_pass {
                green("YES")
            } else if ev.partial_run {
                "no (partial)".to_string()
            } else {
                "no".to_string()
            };
            lines.push(format!("{t}{:<8}{styled_status}{:<14}{cert_str}", ev.mode, tests_str));
        }
    }
    lines.join("\n")
}

fn get_flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    for i in 0..args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        if let Some(rest) = args[i].strip_prefix(&prefix) {
            return Some(rest.to_string());
        }
    }
    None
}

fn get_flag_values(args: &[String], flag: &str) -> Vec<String> {
    let prefix = format!("{flag}=");
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag && i + 1 < args.len() {
            out.push(args[i + 1].clone());
            i += 2;
            continue;
        }
        if let Some(rest) = args[i].strip_prefix(&prefix) {
            out.push(rest.to_string());
        }
        i += 1;
    }
    out
}

fn main() {
    let mut raw_args: Vec<String> = std::env::args().skip(1).collect();
    // Support both `cargo-rigproof <subcmd>` and `cargo rigproof <subcmd>`.
    if raw_args.first().map(String::as_str) == Some("rigproof") {
        raw_args.remove(0);
    }

    let sep_idx = raw_args.iter().position(|a| a == "--");
    let (cli_args, extra_args) = match sep_idx {
        Some(idx) => (raw_args[..idx].to_vec(), raw_args[idx + 1..].to_vec()),
        None => (raw_args, Vec::new()),
    };

    let cmd = cli_args.first().map(String::as_str);
    let json_output = cli_args.iter().any(|a| a == "--json");
    let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let cfg = load_config(&root);
    let env_map = current_env_map();

    match cmd {
        None | Some("--help") | Some("-h") => {
            println!("Usage: cargo rigproof <init|seal|verify|run|ast-check|audit> [--json] [options]");
            process::exit(EXIT_OK);
        }
        Some("init") => {
            let rigproof_dir = root.join(".rigproof");
            let events_dir = root.join(DEFAULT_EVENTS_REL_DIR);
            if let Err(err) = fs::create_dir_all(&events_dir) {
                eprintln!("Error: {err}");
                process::exit(EXIT_USAGE_ERROR);
            }
            let gitignore = rigproof_dir.join(".gitignore");
            if !gitignore.exists() {
                let _ = fs::write(
                    &gitignore,
                    "# Commit manifest.json and events/*.jsonl for PR auditability.\n*.tmp\n",
                );
            }
            if json_output {
                let mut m = BTreeMap::new();
                m.insert("ok".to_string(), JsonValue::Bool(true));
                m.insert(
                    "rigproof_dir".to_string(),
                    JsonValue::Str(rigproof_dir.to_string_lossy().to_string()),
                );
                m.insert(
                    "events_dir".to_string(),
                    JsonValue::Str(events_dir.to_string_lossy().to_string()),
                );
                m.insert(
                    "default_manifest".to_string(),
                    JsonValue::Str(DEFAULT_MANIFEST_REL_PATH.to_string()),
                );
                emit_json(&JsonValue::Object(m));
            } else {
                println!("Initialized {}", rigproof_dir.display());
            }
            process::exit(EXIT_OK);
        }
        Some("seal") => {
            let manifest_opt = get_flag_value(&cli_args, "--manifest").map(PathBuf::from);
            let key_file_opt = get_flag_value(&cli_args, "--key-file").map(PathBuf::from);
            let strict_ast = cli_args.iter().any(|a| a == "--strict-ast") || cfg.strict_ast;
            let target_manifest = resolve_manifest_path(&root, manifest_opt.as_deref(), Some(&cfg));

            if let Err(ManifestError::ResealForbidden(v)) =
                check_reseal_allowed(&root, &target_manifest, &env_map)
            {
                record_seal_event(&root, false, None, vec![v.clone()], Some(&cfg));
                if json_output {
                    let mut m = BTreeMap::new();
                    m.insert("ok".to_string(), JsonValue::Bool(false));
                    m.insert(
                        "status".to_string(),
                        JsonValue::Str("TAMPER_DETECTED".to_string()),
                    );
                    m.insert(
                        "exit_code".to_string(),
                        JsonValue::Int(EXIT_TAMPER_DETECTED as i64),
                    );
                    m.insert(
                        "violations".to_string(),
                        JsonValue::Array(vec![v.to_json()]),
                    );
                    emit_json(&JsonValue::Object(m));
                } else {
                    eprintln!("TAMPER_DETECTED: {}", v.message);
                }
                process::exit(EXIT_TAMPER_DETECTED);
            }

            if strict_ast {
                let ast_violations = check_paths_ast(&root, &[], Some(&cfg));
                if !ast_violations.is_empty() {
                    if json_output {
                        let mut m = BTreeMap::new();
                        m.insert("ok".to_string(), JsonValue::Bool(false));
                        m.insert(
                            "status".to_string(),
                            JsonValue::Str("AST_VIOLATIONS".to_string()),
                        );
                        m.insert(
                            "exit_code".to_string(),
                            JsonValue::Int(EXIT_CONTRACT_FAILURE as i64),
                        );
                        m.insert(
                            "violations".to_string(),
                            JsonValue::Array(ast_violations.iter().map(|v| v.to_json()).collect()),
                        );
                        emit_json(&JsonValue::Object(m));
                    } else {
                        eprintln!(
                            "Seal aborted (--strict-ast): {} AST violation(s) found.",
                            ast_violations.len()
                        );
                        for v in &ast_violations {
                            eprintln!("  {}:{} [{}] {}", v.path, v.line, v.code, v.message);
                        }
                    }
                    process::exit(EXIT_CONTRACT_FAILURE);
                }
            }

            let res = (|| -> Result<_, ManifestError> {
                let secret_key = resolve_secret_key(key_file_opt.as_deref(), &env_map)?;
                let manifest = build_manifest(
                    &root,
                    Some(&cfg),
                    secret_key.as_deref(),
                    None,
                    None,
                    &env_map,
                )?;
                let manifest_sha256 = save_manifest(&manifest, &target_manifest)?;
                record_seal_event(&root, true, Some(manifest_sha256.clone()), Vec::new(), Some(&cfg));
                Ok((manifest, manifest_sha256))
            })();

            match res {
                Ok((manifest, manifest_sha256)) => {
                    if json_output {
                        let mut m = BTreeMap::new();
                        m.insert("ok".to_string(), JsonValue::Bool(true));
                        m.insert(
                            "manifest_path".to_string(),
                            JsonValue::Str(target_manifest.to_string_lossy().to_string()),
                        );
                        m.insert(
                            "manifest_sha256".to_string(),
                            JsonValue::Str(manifest_sha256),
                        );
                        m.insert(
                            "sealed_files".to_string(),
                            JsonValue::Int(manifest.files.len() as i64),
                        );
                        m.insert(
                            "expected_test_count".to_string(),
                            JsonValue::Int(manifest.expected_test_count as i64),
                        );
                        m.insert(
                            "baseline_skipped_count".to_string(),
                            JsonValue::Int(manifest.baseline_skipped_nodeids.len() as i64),
                        );
                        m.insert(
                            "hmac_signed".to_string(),
                            JsonValue::Bool(manifest.hmac_sha256.is_some()),
                        );
                        emit_json(&JsonValue::Object(m));
                    } else {
                        println!(
                            "Sealed {} file(s), {} test(s) -> {}",
                            manifest.files.len(),
                            manifest.expected_test_count,
                            target_manifest.display()
                        );
                    }
                    process::exit(EXIT_OK);
                }
                Err(err) => {
                    if json_output {
                        let mut m = BTreeMap::new();
                        m.insert("ok".to_string(), JsonValue::Bool(false));
                        m.insert("error".to_string(), JsonValue::Str(err.to_string()));
                        m.insert(
                            "exit_code".to_string(),
                            JsonValue::Int(EXIT_USAGE_ERROR as i64),
                        );
                        emit_json(&JsonValue::Object(m));
                    } else {
                        eprintln!("Error: {err}");
                    }
                    process::exit(EXIT_USAGE_ERROR);
                }
            }
        }
        Some("verify") => {
            let manifest_opt = get_flag_value(&cli_args, "--manifest").map(PathBuf::from);
            let key_file_opt = get_flag_value(&cli_args, "--key-file").map(PathBuf::from);
            match verify_workspace(
                &root,
                manifest_opt.as_deref(),
                key_file_opt.as_deref(),
                &env_map,
                Some(&cfg),
                false,
            ) {
                Ok((result, _)) => {
                    record_verify_event(&root, &result, "cargo rigproof verify", Some(&cfg));
                    let exit_code = if result.ok {
                        EXIT_OK
                    } else {
                        EXIT_TAMPER_DETECTED
                    };
                    if json_output {
                        emit_json(&result.to_json(exit_code));
                    } else if result.ok {
                        println!("VERIFIED {} sealed file(s) intact.", result.checked_files);
                    } else {
                        eprintln!("TAMPER_DETECTED: {} violation(s)", result.violations.len());
                        for v in &result.violations {
                            eprintln!("  [{}] {}", v.code, v.message);
                        }
                    }
                    process::exit(exit_code);
                }
                Err(err) => {
                    if json_output {
                        let mut m = BTreeMap::new();
                        m.insert("ok".to_string(), JsonValue::Bool(false));
                        m.insert("error".to_string(), JsonValue::Str(err.to_string()));
                        m.insert(
                            "exit_code".to_string(),
                            JsonValue::Int(EXIT_USAGE_ERROR as i64),
                        );
                        emit_json(&JsonValue::Object(m));
                    } else {
                        eprintln!("Usage error: {err}");
                    }
                    process::exit(EXIT_USAGE_ERROR);
                }
            }
        }
        Some("run") => {
            let manifest_opt = get_flag_value(&cli_args, "--manifest").map(PathBuf::from);
            let key_file_opt = get_flag_value(&cli_args, "--key-file").map(PathBuf::from);
            let focus = get_flag_values(&cli_args, "--focus");
            let max_chars = get_flag_value(&cli_args, "--max-chars")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(cfg.max_chars);

            let res = execute_sealed_run(
                &root,
                ExecuteRunOptions {
                    manifest_path: manifest_opt.as_deref(),
                    key_file: key_file_opt.as_deref(),
                    focus: focus.clone(),
                    extra_args: extra_args.clone(),
                    max_chars: Some(max_chars),
                    env: env_map,
                    config: Some(cfg.clone()),
                    cargo_bin: None,
                },
            );

            match res {
                Ok(report) => {
                    let mut cmd_parts = vec!["cargo".to_string(), "rigproof".to_string(), "run".to_string()];
                    for f in &focus {
                        cmd_parts.push("--focus".to_string());
                        cmd_parts.push(f.clone());
                    }
                    if !extra_args.is_empty() {
                        cmd_parts.push("--".to_string());
                        cmd_parts.extend(extra_args);
                    }
                    record_run_event(&root, &report, &cmd_parts.join(" "), Some(&cfg));
                    if json_output {
                        emit_json(&report.to_json());
                    } else {
                        println!("{}", format_run_human(&report));
                    }
                    process::exit(report.exit_code);
                }
                Err(err) => {
                    if json_output {
                        let mut m = BTreeMap::new();
                        m.insert("ok".to_string(), JsonValue::Bool(false));
                        m.insert("error".to_string(), JsonValue::Str(err.to_string()));
                        m.insert(
                            "exit_code".to_string(),
                            JsonValue::Int(EXIT_USAGE_ERROR as i64),
                        );
                        emit_json(&JsonValue::Object(m));
                    } else {
                        eprintln!("Usage error: {err}");
                    }
                    process::exit(EXIT_USAGE_ERROR);
                }
            }
        }
        Some("ast-check") => {
            let target_paths: Vec<String> = cli_args
                .iter()
                .skip(1)
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .collect();
            let violations = check_paths_ast(&root, &target_paths, Some(&cfg));
            let exit_code = if violations.is_empty() {
                EXIT_OK
            } else {
                EXIT_CONTRACT_FAILURE
            };
            if json_output {
                let mut m = BTreeMap::new();
                m.insert("ok".to_string(), JsonValue::Bool(violations.is_empty()));
                m.insert("exit_code".to_string(), JsonValue::Int(exit_code as i64));
                m.insert(
                    "violation_count".to_string(),
                    JsonValue::Int(violations.len() as i64),
                );
                m.insert(
                    "violations".to_string(),
                    JsonValue::Array(violations.iter().map(|v| v.to_json()).collect()),
                );
                emit_json(&JsonValue::Object(m));
            } else if violations.is_empty() {
                println!("AST CHECK PASSED: no reward-hacking patterns found.");
            } else {
                eprintln!("AST CHECK FAILED: {} violation(s)", violations.len());
                for v in &violations {
                    eprintln!("  {}:{} [{}] {}", v.path, v.line, v.code, v.message);
                }
            }
            process::exit(exit_code);
        }
        Some("audit") => {
            let last = get_flag_value(&cli_args, "--last")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(20);
            let summary = summarize_audit(&root, last, Some(&cfg));
            if json_output {
                emit_json(&summary.to_json());
            } else {
                println!("{}", format_audit_human(&summary));
            }
            let exit_code = if summary.integrity_ok {
                EXIT_OK
            } else {
                EXIT_TAMPER_DETECTED
            };
            process::exit(exit_code);
        }
        Some(other) => {
            eprintln!("Unknown subcommand: {other}");
            process::exit(EXIT_USAGE_ERROR);
        }
    }
}
