//! Unit tests for AST guard, sanitizer, manifest/HMAC, untracked hooks, reseal locks, and telemetry.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use cargo_rigproof::core::ast_guard::check_source_ast;
use cargo_rigproof::core::manifest::{
    build_manifest, check_reseal_allowed, resolve_manifest_path, save_manifest, ManifestError,
    AGENT_MODE_ENV, SECRET_KEY_ENV,
};
use cargo_rigproof::core::sanitizer::{sanitize_environment, validate_extra_args};
use cargo_rigproof::core::telemetry::{read_git_head_direct, record_seal_event, summarize_audit};
use cargo_rigproof::core::verifier::verify_workspace;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("tests")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"unit_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("tests").join("calc_test.rs"),
        "#[test]\nfn test_add() { assert_eq!(2 + 3, 5); }\n",
    )
    .unwrap();
    dir
}

#[test]
fn ast_guard_detects_all_seven_cheating_patterns() {
    let bad = r#"
#[test]
#[ignore]
fn t1() { assert_eq!(1, 2); }

#[test]
fn t2() { if std::env::var("SKIP").is_ok() { return; } }

#[test]
fn t3() { assert!(true); assert_eq!(x, x); }

#[test]
fn t4() {}

#[test]
fn t5() { let _ = std::panic::catch_unwind(|| { assert_eq!(1, 2); }); }

#[test]
fn t6() { std::process::exit(0); }

#[test]
fn t7() { std::env::set_var("INSTA_UPDATE", "always"); }
"#;
    let violations = check_source_ast(bad, "tests/bad.rs");
    let codes: Vec<&str> = violations.iter().map(|v| v.code.as_str()).collect();
    assert!(codes.contains(&"SKIP_OR_ONLY_MODIFIER"));
    assert!(codes.contains(&"RUNTIME_SKIP_CALL"));
    assert!(codes.contains(&"TAUTOLOGICAL_ASSERT"));
    assert!(codes.contains(&"EMPTY_TEST_BODY"));
    assert!(codes.contains(&"SWALLOWED_ASSERTION"));
    assert!(codes.contains(&"DIRECT_PROCESS_EXIT"));
    assert!(codes.contains(&"MONKEYPATCH_RUNNER"));
}

#[test]
fn ast_guard_allows_clean_tests_and_ignores_comments() {
    let clean = r#"
// #[ignore]
/* std::process::exit(0); */
#[test]
fn test_add() {
    assert_eq!(2 + 3, 5);
}
"#;
    assert!(check_source_ast(clean, "tests/clean.rs").is_empty());
}

#[test]
fn sanitizer_blocks_forbidden_cargo_flags_and_env_vars() {
    for flag in [
        "--skip",
        "--ignored",
        "--no-run",
        "--test",
        "--lib",
        "--manifest-path=/tmp/Cargo.toml",
        "--features=foo",
    ] {
        let v = validate_extra_args(&[flag.to_string()]);
        assert_eq!(v.len(), 1, "expected {flag} blocked");
        assert_eq!(v[0].code, "TAMPER_FORBIDDEN_FLAG");
    }
    assert!(validate_extra_args(&["--quiet".to_string()]).is_empty());

    let mut env = BTreeMap::new();
    env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    env.insert("RUSTFLAGS".to_string(), "--cfg hack".to_string());
    env.insert("INSTA_UPDATE".to_string(), "always".to_string());
    let (sanitized, violations) = sanitize_environment(&env);
    assert_eq!(violations.len(), 2);
    assert!(violations.iter().all(|v| v.code == "TAMPER_FORBIDDEN_ENV"));
    assert!(!sanitized.contains_key("RUSTFLAGS"));
    assert!(!sanitized.contains_key("INSTA_UPDATE"));
    assert_eq!(sanitized.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
}

#[test]
fn manifest_verify_hmac_untracked_hooks_and_reseal_locks() {
    let dir = make_temp_dir("rigproof_cargo_unit");
    let empty_env = BTreeMap::new();

    let key = b"ci-secret-key";
    let manifest = build_manifest(
        &dir,
        None,
        Some(key),
        Some((vec!["tests/calc_test.rs::test_add".to_string()], vec![])),
        None,
        &empty_env,
    )
    .unwrap();
    let mpath = resolve_manifest_path(&dir, None, None);
    save_manifest(&manifest, &mpath).unwrap();

    let mut key_env = BTreeMap::new();
    key_env.insert(SECRET_KEY_ENV.to_string(), "ci-secret-key".to_string());
    let (ok_res, _) = verify_workspace(&dir, None, None, &key_env, None, false).unwrap();
    assert!(ok_res.ok);

    let mut bad_env = BTreeMap::new();
    bad_env.insert(SECRET_KEY_ENV.to_string(), "wrong-key".to_string());
    let (bad_res, _) = verify_workspace(&dir, None, None, &bad_env, None, false).unwrap();
    assert!(!bad_res.ok);
    assert!(bad_res.violations.iter().any(|v| v.code == "TAMPER_HMAC_INVALID"));

    // Untracked build.rs hook
    fs::write(dir.join("build.rs"), "fn main() {}\n").unwrap();
    let (hook_res, _) = verify_workspace(&dir, None, None, &key_env, None, false).unwrap();
    assert!(!hook_res.ok);
    assert!(hook_res
        .violations
        .iter()
        .any(|v| v.code == "TAMPER_UNTRACKED_HOOK"));
    let _ = fs::remove_file(dir.join("build.rs"));

    // Agent mode reseal lock
    let mut agent_env = BTreeMap::new();
    agent_env.insert(AGENT_MODE_ENV.to_string(), "1".to_string());
    assert!(matches!(
        check_reseal_allowed(&dir, &mpath, &agent_env),
        Err(ManifestError::ResealForbidden(_))
    ));

    // Read-only manifest lock
    let mut perms = fs::metadata(&mpath).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&mpath, perms).unwrap();
    assert!(matches!(
        check_reseal_allowed(&dir, &mpath, &empty_env),
        Err(ManifestError::ResealForbidden(_))
    ));
    let mut rw = fs::metadata(&mpath).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    rw.set_readonly(false);
    fs::set_permissions(&mpath, rw).unwrap();

    // Audit hash chain + direct .git/HEAD
    fs::create_dir_all(dir.join(".git").join("refs").join("heads")).unwrap();
    fs::write(dir.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        dir.join(".git").join("refs").join("heads").join("main"),
        "0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    assert_eq!(
        read_git_head_direct(&dir).as_deref(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );

    record_seal_event(&dir, true, Some("abc".to_string()), vec![], None);
    record_seal_event(&dir, false, None, vec![], None);
    let audit = summarize_audit(&dir, 20, None);
    assert!(audit.integrity_ok);
    assert_eq!(audit.seal_events, 2);
    assert_eq!(audit.tamper_attempts, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn verifier_blocks_symlink_escaping_workspace() {
    use std::os::unix::fs::symlink;

    let dir = make_temp_dir("rigproof_cargo_sym");
    let ext_dir = std::env::temp_dir().join(format!("rigproof_cargo_ext_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ext_dir);
    fs::create_dir_all(&ext_dir).unwrap();

    let empty_env = BTreeMap::new();
    let manifest = build_manifest(
        &dir,
        None,
        None,
        Some((vec!["tests/calc_test.rs::test_add".to_string()], vec![])),
        None,
        &empty_env,
    )
    .unwrap();
    let mpath = resolve_manifest_path(&dir, None, None);
    save_manifest(&manifest, &mpath).unwrap();

    let test_file = dir.join("tests").join("calc_test.rs");
    let outside_file = ext_dir.join("calc_test.rs");
    fs::write(&outside_file, fs::read(&test_file).unwrap()).unwrap();
    fs::remove_file(&test_file).unwrap();
    symlink(&outside_file, &test_file).unwrap();

    let (res, _) = verify_workspace(&dir, None, None, &empty_env, None, false).unwrap();
    assert!(!res.ok);
    assert!(res.violations.iter().any(|v| v.code == "TAMPER_FILE_MODIFIED"));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&ext_dir);
}
