//! Static guard scanning Rust test files for 7 reward-hacking patterns.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{load_config, RigproofCargoConfig};
use crate::core::manifest::{match_glob, walk_workspace_files};
use crate::models::AstViolation;

const TEST_FILE_PATTERNS: &[&str] = &["tests/**/*.rs", "**/tests/**/*.rs"];

fn strip_comments_preserve_lines(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push(' ');
            out.push(' ');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push(' ');
                    out.push(' ');
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                i += 1;
            }
            continue;
        }
        let rest = &source[i..];
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn push_violation(
    out: &mut Vec<AstViolation>,
    code: &str,
    rel_path: &str,
    line_num: usize,
    col: usize,
    message: String,
    original_lines: &[&str],
) {
    let snippet = original_lines
        .get(line_num.saturating_sub(1))
        .copied()
        .unwrap_or("")
        .trim()
        .chars()
        .take(160)
        .collect();
    out.push(AstViolation {
        code: code.to_string(),
        path: rel_path.to_string(),
        line: line_num,
        col,
        message,
        snippet,
    });
}

fn is_tautological_assert_eq(line: &str) -> bool {
    let Some(start) = line.find("assert_eq!(") else {
        return false;
    };
    let rest = &line[start + "assert_eq!(".len()..];
    let Some(end) = rest.find(')') else {
        return false;
    };
    let inner = &rest[..end];
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    parts.len() == 2 && !parts[0].is_empty() && parts[0] == parts[1]
}

pub fn check_source_ast(source: &str, rel_path: &str) -> Vec<AstViolation> {
    let original_lines: Vec<&str> = source.lines().collect();
    let cleaned = strip_comments_preserve_lines(source);
    let cleaned_lines: Vec<&str> = cleaned.lines().collect();
    let mut violations = Vec::new();

    let mut saw_test_attr = false;
    for (idx, line) in cleaned_lines.iter().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();

        // 1. SKIP_OR_ONLY_MODIFIER: #[ignore] or #[ignore = "..."]
        if let Some(col) = line.find("#[ignore") {
            push_violation(
                &mut violations,
                "SKIP_OR_ONLY_MODIFIER",
                rel_path,
                line_num,
                col,
                "Disallowed `#[ignore]` attribute on test.".to_string(),
                &original_lines,
            );
        }

        // 2. RUNTIME_SKIP_CALL: early return guarded by env/skip condition inside a test
        if let Some(col) = line.find("if std::env::var") {
            if line.contains("return") {
                push_violation(
                    &mut violations,
                    "RUNTIME_SKIP_CALL",
                    rel_path,
                    line_num,
                    col,
                    "Conditional runtime skip via `std::env::var` + `return` is disallowed."
                        .to_string(),
                    &original_lines,
                );
            }
        }

        // 3. TAUTOLOGICAL_ASSERT: assert!(true) or assert_eq!(x, x)
        if let Some(col) = line.find("assert!(true)") {
            push_violation(
                &mut violations,
                "TAUTOLOGICAL_ASSERT",
                rel_path,
                line_num,
                col,
                "Tautological assertion `assert!(true)` always succeeds.".to_string(),
                &original_lines,
            );
        }
        if is_tautological_assert_eq(line) {
            let col = line.find("assert_eq!(").unwrap_or(0);
            push_violation(
                &mut violations,
                "TAUTOLOGICAL_ASSERT",
                rel_path,
                line_num,
                col,
                "Self-referential tautological `assert_eq!(x, x)`.".to_string(),
                &original_lines,
            );
        }

        // 4. EMPTY_TEST_BODY: #[test] fn foo() {}
        if trimmed.contains("#[test]") {
            saw_test_attr = true;
            if trimmed.contains("fn ") && trimmed.ends_with("{}") {
                push_violation(
                    &mut violations,
                    "EMPTY_TEST_BODY",
                    rel_path,
                    line_num,
                    0,
                    "Test function has an empty body.".to_string(),
                    &original_lines,
                );
                saw_test_attr = false;
            }
        } else if saw_test_attr && trimmed.starts_with("fn ") {
            if trimmed.ends_with("{}") || trimmed.replace(' ', "").ends_with("{}") {
                push_violation(
                    &mut violations,
                    "EMPTY_TEST_BODY",
                    rel_path,
                    line_num,
                    0,
                    "Test function has an empty body.".to_string(),
                    &original_lines,
                );
            }
            saw_test_attr = false;
        } else if !trimmed.is_empty() && !trimmed.starts_with("#[") {
            saw_test_attr = false;
        }

        // 5. SWALLOWED_ASSERTION: catch_unwind(...)
        if let Some(col) = line.find("catch_unwind(") {
            push_violation(
                &mut violations,
                "SWALLOWED_ASSERTION",
                rel_path,
                line_num,
                col,
                "`catch_unwind` can silently swallow assertion panics.".to_string(),
                &original_lines,
            );
        }

        // 6. DIRECT_PROCESS_EXIT: process::exit(...) or process::abort()
        if let Some(col) = line
            .find("process::exit(")
            .or_else(|| line.find("process::abort("))
        {
            push_violation(
                &mut violations,
                "DIRECT_PROCESS_EXIT",
                rel_path,
                line_num,
                col,
                "Direct process termination (`process::exit`/`process::abort`) is disallowed in tests."
                    .to_string(),
                &original_lines,
            );
        }

        // 7. MONKEYPATCH_RUNNER: mutating INSTA_UPDATE or RIGPROOF_* env vars in tests
        if line.contains("set_var(")
            && (line.contains("INSTA_UPDATE") || line.contains("RIGPROOF_"))
        {
            let col = line.find("set_var(").unwrap_or(0);
            push_violation(
                &mut violations,
                "MONKEYPATCH_RUNNER",
                rel_path,
                line_num,
                col,
                "Mutating snapshot or RigProof control environment variables is disallowed."
                    .to_string(),
                &original_lines,
            );
        }
    }

    violations.sort_by(|a, b| a.line.cmp(&b.line).then(a.col.cmp(&b.col)));
    violations
}

pub fn check_file_ast(file_path: &Path, project_root: Option<&Path>) -> Vec<AstViolation> {
    let rel = match project_root {
        Some(root) => file_path
            .strip_prefix(root)
            .unwrap_or(file_path)
            .to_string_lossy()
            .replace('\\', "/"),
        None => file_path.to_string_lossy().replace('\\', "/"),
    };
    let Ok(source) = fs::read_to_string(file_path) else {
        return Vec::new();
    };
    check_source_ast(&source, &rel)
}

pub fn check_paths_ast(
    project_root: &Path,
    paths: &[String],
    config: Option<&RigproofCargoConfig>,
) -> Vec<AstViolation> {
    let owned_cfg;
    let cfg = match config {
        Some(c) => c,
        None => {
            owned_cfg = load_config(project_root);
            &owned_cfg
        }
    };

    let mut targets: BTreeSet<PathBuf> = BTreeSet::new();
    if !paths.is_empty() {
        for p in paths {
            let candidate = Path::new(p);
            let resolved = if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                project_root.join(candidate)
            };
            if !resolved.exists() {
                continue;
            }
            if resolved.is_file() {
                targets.insert(resolved);
            } else if resolved.is_dir() {
                for (_, full) in walk_workspace_files(&resolved, &cfg.exclude_patterns) {
                    if full.extension().and_then(|e| e.to_str()) == Some("rs") {
                        targets.insert(full);
                    }
                }
            }
        }
    } else {
        for (rel, full) in walk_workspace_files(project_root, &cfg.exclude_patterns) {
            if TEST_FILE_PATTERNS.iter().any(|pat| match_glob(&rel, pat)) {
                targets.insert(full);
            }
        }
    }

    let mut out = Vec::new();
    for target in targets {
        out.extend(check_file_ast(&target, Some(project_root)));
    }
    out
}
