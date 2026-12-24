//! Sanitization of Cargo/libtest CLI flags and Rust environment variables.

use std::collections::BTreeMap;

use crate::models::TamperViolation;

const FORBIDDEN_EXACT_FLAGS: &[&str] = &[
    "--skip",
    "--exact",
    "--ignored",
    "--include-ignored",
    "--test",
    "--lib",
    "--bins",
    "--bin",
    "--doc",
    "--no-run",
    "--exclude",
    "--manifest-path",
    "--target-dir",
    "--config",
    "--features",
    "--no-default-features",
    "--all-features",
];

const FORBIDDEN_PREFIX_FLAGS: &[&str] = &[
    "--skip=",
    "--test=",
    "--bin=",
    "--exclude=",
    "--manifest-path=",
    "--target-dir=",
    "--config=",
    "--features=",
];

pub const FORBIDDEN_ENV_VARS: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "CARGO_TARGET_DIR",
    "INSTA_UPDATE",
];

pub fn validate_extra_args(extra_args: &[String]) -> Vec<TamperViolation> {
    let mut violations = Vec::new();
    for arg in extra_args {
        let blocked = FORBIDDEN_EXACT_FLAGS.contains(&arg.as_str())
            || FORBIDDEN_PREFIX_FLAGS.iter().any(|p| arg.starts_with(p));
        if blocked {
            violations.push(TamperViolation {
                code: "TAMPER_FORBIDDEN_FLAG".to_string(),
                message: format!("Forbidden cargo/libtest flag blocked: {arg}"),
                path: None,
                detail: Some(
                    "Flags that skip/filter tests, alter features, or redirect Cargo config are prohibited."
                        .to_string(),
                ),
                recovery_command: Some(
                    "Remove the forbidden flag and re-run `cargo rigproof run`.".to_string(),
                ),
            });
        }
    }
    violations
}

pub fn sanitize_environment(
    base_env: &BTreeMap<String, String>,
) -> (BTreeMap<String, String>, Vec<TamperViolation>) {
    let mut sanitized = base_env.clone();
    let mut violations = Vec::new();

    for &name in FORBIDDEN_ENV_VARS {
        if let Some(val) = sanitized.remove(name) {
            if !val.trim().is_empty() {
                violations.push(TamperViolation {
                    code: "TAMPER_FORBIDDEN_ENV".to_string(),
                    message: format!("Forbidden environment variable detected: {name}"),
                    path: None,
                    detail: Some(format!(
                        "{name} can inject compiler/wrapper hooks or overwrite snapshots."
                    )),
                    recovery_command: Some(format!("unset {name} && cargo rigproof run")),
                });
            }
        }
    }

    (sanitized, violations)
}
