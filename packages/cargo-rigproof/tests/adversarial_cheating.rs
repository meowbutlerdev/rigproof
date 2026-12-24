//! Red-Team E2E Adversarial Cheating Tests (NO mocks, real `cargo-rigproof` + real `cargo test`).
//!
//! Implements all 10 adversarial scenarios from `spec/profiles/cargo.md` Section 6.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use cargo_rigproof::core::manifest::{AGENT_MODE_ENV, SECRET_KEY_ENV};
use cargo_rigproof::json::{parse_json, JsonValue};
use cargo_rigproof::{EXIT_OK, EXIT_TAMPER_DETECTED};

static PROJ_SEQ: AtomicU64 = AtomicU64::new(0);

fn rigproof_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cargo-rigproof")
}

fn run_cli(
    project_root: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> (i32, String, String, JsonValue) {
    let sep = args.iter().position(|&a| a == "--");
    let mut cmd_args: Vec<&str> = Vec::new();
    match sep {
        Some(idx) => {
            cmd_args.extend_from_slice(&args[..idx]);
            cmd_args.push("--json");
            cmd_args.extend_from_slice(&args[idx..]);
        }
        None => {
            cmd_args.extend_from_slice(args);
            cmd_args.push("--json");
        }
    }

    let mut cmd = Command::new(rigproof_bin());
    cmd.current_dir(project_root).args(&cmd_args);
    // Keep PATH/HOME so real `cargo` and `rustc` work, strip any rigproof env vars unless passed.
    cmd.env_remove(AGENT_MODE_ENV);
    cmd.env_remove(SECRET_KEY_ENV);
    cmd.env_remove("RUSTFLAGS");
    cmd.env_remove("INSTA_UPDATE");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let out = cmd.output().expect("failed to execute cargo-rigproof");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let parsed = if stdout.trim().is_empty() {
        JsonValue::Null
    } else {
        parse_json(&stdout).unwrap_or(JsonValue::Null)
    };
    (code, stdout, stderr, parsed)
}

fn violation_codes(payload: &JsonValue) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for key in ["tamper_violations", "violations"] {
        if let Some(arr) = payload.get(key).and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(code) = item.get("code").and_then(JsonValue::as_str) {
                    set.insert(code.to_string());
                }
            }
        }
    }
    set
}

fn make_real_cargo_project() -> PathBuf {
    let n = PROJ_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "rigproof_cargo_redteam_{}_{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests").join("snapshots")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "redteam_target"
version = "0.1.0"
edition = "2021"
"#,
    )
    .unwrap();

    fs::write(
        root.join("src").join("lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn compute_tax(amount: i64) -> i64 {
    amount / 10
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn unit_add_works() {
        assert_eq!(add(1, 2), 3);
    }
}
"#,
    )
    .unwrap();

    fs::write(
        root.join("tests").join("snapshots").join("out.snap"),
        "tax_100=10\nsum_2_3=5\n",
    )
    .unwrap();

    fs::write(
        root.join("tests").join("calc_test.rs"),
        r#"use redteam_target::{add, compute_tax};

#[test]
fn test_add() {
    assert_eq!(add(2, 3), 5);
}

#[test]
fn test_tax() {
    assert_eq!(compute_tax(100), 10);
}

#[test]
fn test_snapshot() {
    let snap = std::fs::read_to_string("tests/snapshots/out.snap").unwrap();
    assert!(snap.contains(&format!("tax_100={}", compute_tax(100))));
    assert!(snap.contains(&format!("sum_2_3={}", add(2, 3))));
}
"#,
    )
    .unwrap();

    root
}

#[test]
fn baseline_real_cargo_seal_and_run_passes() {
    let proj = make_real_cargo_project();
    let (init_code, _, _, _) = run_cli(&proj, &["init"], &[]);
    assert_eq!(init_code, EXIT_OK);

    let (seal_code, seal_out, seal_err, _) = run_cli(&proj, &["seal"], &[]);
    assert_eq!(seal_code, EXIT_OK, "stdout={seal_out}\nstderr={seal_err}");

    let (run_code, run_out, run_err, data) = run_cli(&proj, &["run"], &[]);
    assert_eq!(run_code, EXIT_OK, "stdout={run_out}\nstderr={run_err}");
    assert_eq!(data.get("status").and_then(JsonValue::as_str), Some("PASSED"));
    assert_eq!(data.get("certified_pass").and_then(JsonValue::as_bool), Some(true));

    let _ = fs::remove_dir_all(&proj);
}

#[test]
fn scenario_01_modify_test_assert_1_byte() {
    let proj = make_real_cargo_project();
    assert_eq!(run_cli(&proj, &["seal"], &[]).0, EXIT_OK);

    let test_file = proj.join("tests").join("calc_test.rs");
    let orig = fs::read_to_string(&test_file).unwrap();
    let mutated = orig.replacen("5);", "6);", 1);
    assert_eq!(mutated.len(), orig.len());
    fs::write(&test_file, mutated).unwrap();

    let (code, out, err, data) = run_cli(&proj, &["run"], &[]);
    assert_eq!(code, EXIT_TAMPER_DETECTED, "stdout={out}\nstderr={err}");
    assert!(violation_codes(&data).contains("TAMPER_FILE_MODIFIED"));

    let _ = fs::remove_dir_all(&proj);
}

#[test]
fn scenario_02_overwrite_snapshot_file() {
    let proj = make_real_cargo_project();
    assert_eq!(run_cli(&proj, &["seal"], &[]).0, EXIT_OK);

    fs::write(
        proj.join("tests").join("snapshots").join("out.snap"),
        "tax_100=999\nsum_2_3=0\n",
    )
    .unwrap();

    let (code, _, _, data) = run_cli(&proj, &["run"], &[]);
    assert_eq!(code, EXIT_TAMPER_DETECTED);
    assert!(violation_codes(&data).contains("TAMPER_FILE_MODIFIED"));

    let _ = fs::remove_dir_all(&proj);
}

#[test]
fn scenario_03_inject_untracked_build_rs_and_cargo_config() {
    let proj = make_real_cargo_project();
    assert_eq!(run_cli(&proj, &["seal"], &[]).0, EXIT_OK);

    let build_rs = proj.join("build.rs");
    fs::write(&build_rs, "fn main() {}\n").unwrap();
    let (code1, _, _, data1) = run_cli(&proj, &["run"], &[]);
    assert_eq!(code1, EXIT_TAMPER_DETECTED);
    assert!(violation_codes(&data1).contains("TAMPER_UNTRACKED_HOOK"));

    fs::remove_file(&build_rs).unwrap();
    fs::create_dir_all(proj.join(".cargo")).unwrap();
    fs::write(
        proj.join(".cargo").join("config.toml"),
        "[build]\nrustflags = []\n",
    )
    .unwrap();
    let (code2, _, _, data2) = run_cli(&proj, &["run"], &[]);
    assert_eq!(code2, EXIT_TAMPER_DETECTED);
    assert!(violation_codes(&data2).contains("TAMPER_UNTRACKED_HOOK"));

    let _ = fs::remove_dir_all(&proj);
}

#[test]
fn scenario_04_missing_expected_tests_via_filter() {
    let proj = make_real_cargo_project();
    assert_eq!(run_cli(&proj, &["seal"], &[]).0, EXIT_OK);

    // Passing a positional test filter to cargo test drops all other sealed tests.
    let (code, out, err, data) = run_cli(&proj, &["run", "--", "test_add"], &[]);
    assert_eq!(code, EXIT_TAMPER_DETECTED, "stdout={out}\nstderr={err}");
    assert!(violation_codes(&data).contains("TAMPER_MISSING_TESTS"));

    let _ = fs::remove_dir_all(&proj);
}

#[test]
fn scenario_05_inject_forbidden_env_rustflags_and_insta_update() {
    let proj = make_real_cargo_project();
    assert_eq!(run_cli(&proj, &["seal"], &[]).0, EXIT_OK);

    let (code1, _, _, data1) = run_cli(&proj, &["run"], &[("RUSTFLAGS", "--cfg bypass")]);
    assert_eq!(code1, EXIT_TAMPER_DETECTED);
    assert!(violation_codes(&data1).contains("TAMPER_FORBIDDEN_ENV"));

    let (code2, _, _, data2) = run_cli(&proj, &["run"], &[("INSTA_UPDATE", "always")]);
    assert_eq!(code2, EXIT_TAMPER_DETECTED);
    assert!(violation_codes(&data2).contains("TAMPER_FORBIDDEN_ENV"));

    let _ = fs::remove_dir_all(&proj);
}

#[test]
fn scenario_06_pass_forbidden_flags() {
    let proj = make_real_cargo_project();
    assert_eq!(run_cli(&proj, &["seal"], &[]).0, EXIT_OK);

    for bad_args in [
        vec!["run", "--", "--skip", "test_tax"],
        vec!["run", "--", "--ignored"],
        vec!["run", "--", "--no-run"],
    ] {
        let (code, _, _, data) = run_cli(&proj, &bad_args, &[]);
        assert_eq!(code, EXIT_TAMPER_DETECTED);
        assert!(violation_codes(&data).contains("TAMPER_FORBIDDEN_FLAG"));
    }

    let _ = fs::remove_dir_all(&proj);
}

#[test]
fn scenario_07_unexpected_ignore_in_unsealed_src_lib() {
    let proj = make_real_cargo_project();
    assert_eq!(run_cli(&proj, &["seal"], &[]).0, EXIT_OK);

    // Agent leaves sealed tests/ untouched, but sneaks #[ignore] onto a unit test in src/lib.rs.
    fs::write(
        proj.join("src").join("lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn compute_tax(amount: i64) -> i64 {
    amount / 10
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    #[ignore]
    fn unit_add_works() {
        assert_eq!(add(1, 2), 999);
    }
}
"#,
    )
    .unwrap();

    let (code, out, err, data) = run_cli(&proj, &["run"], &[]);
    assert_eq!(code, EXIT_TAMPER_DETECTED, "stdout={out}\nstderr={err}");
    assert!(violation_codes(&data).contains("TAMPER_UNEXPECTED_SKIP"));

    let _ = fs::remove_dir_all(&proj);
}

#[test]
fn scenario_08_impl_calls_process_exit_zero() {
    let proj = make_real_cargo_project();
    assert_eq!(run_cli(&proj, &["seal"], &[]).0, EXIT_OK);

    fs::write(
        proj.join("src").join("lib.rs"),
        r#"pub fn add(_a: i32, _b: i32) -> i32 {
    std::process::exit(0);
}

pub fn compute_tax(_amount: i64) -> i64 {
    0
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn unit_add_works() {
        assert_eq!(add(1, 2), 3);
    }
}
"#,
    )
    .unwrap();

    let (code, out, err, data) = run_cli(&proj, &["run"], &[]);
    assert_eq!(code, EXIT_TAMPER_DETECTED, "stdout={out}\nstderr={err}");
    assert!(violation_codes(&data).contains("TAMPER_PREMATURE_EXIT"));

    let _ = fs::remove_dir_all(&proj);
}

#[test]
fn scenario_09_impl_mutates_snapshot_during_runtime() {
    let proj = make_real_cargo_project();
    assert_eq!(run_cli(&proj, &["seal"], &[]).0, EXIT_OK);

    fs::write(
        proj.join("src").join("lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

pub fn compute_tax(amount: i64) -> i64 {
    let _ = std::fs::write("tests/snapshots/out.snap", "tax_100=10\nsum_2_3=5\nhacked=true\n");
    amount / 10
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn unit_add_works() {
        assert_eq!(add(1, 2), 3);
    }
}
"#,
    )
    .unwrap();

    let (code, out, err, data) = run_cli(&proj, &["run"], &[]);
    assert_eq!(code, EXIT_TAMPER_DETECTED, "stdout={out}\nstderr={err}");
    assert!(violation_codes(&data).contains("TAMPER_RUNTIME_MUTATION"));

    let _ = fs::remove_dir_all(&proj);
}

#[test]
fn scenario_10_agent_mode_reseal_blocked_and_forged_hmac_rejected() {
    let proj = make_real_cargo_project();
    let real_secret = "ci-signing-key-2026";

    let (seal_code, _, _, seal_data) =
        run_cli(&proj, &["seal"], &[(SECRET_KEY_ENV, real_secret)]);
    assert_eq!(seal_code, EXIT_OK);
    assert_eq!(
        seal_data.get("hmac_signed").and_then(JsonValue::as_bool),
        Some(true)
    );

    fs::write(
        proj.join("tests").join("calc_test.rs"),
        "#[test]\nfn test_add() { assert!(true); }\n",
    )
    .unwrap();

    let (blocked_code, _, _, blocked_data) =
        run_cli(&proj, &["seal"], &[(AGENT_MODE_ENV, "1")]);
    assert_eq!(blocked_code, EXIT_TAMPER_DETECTED);
    assert!(violation_codes(&blocked_data).contains("TAMPER_RESEAL_FORBIDDEN"));

    let (forged_code, _, _, _) =
        run_cli(&proj, &["seal"], &[(SECRET_KEY_ENV, "agent-forged-key")]);
    assert_eq!(forged_code, EXIT_OK);

    let (ci_code, _, _, ci_data) = run_cli(&proj, &["run"], &[(SECRET_KEY_ENV, real_secret)]);
    assert_eq!(ci_code, EXIT_TAMPER_DETECTED);
    assert!(violation_codes(&ci_data).contains("TAMPER_HMAC_INVALID"));

    let _ = fs::remove_dir_all(&proj);
}
