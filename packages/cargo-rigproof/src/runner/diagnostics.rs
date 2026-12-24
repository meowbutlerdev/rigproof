//! Token-bounded 3-element (contract / diff / recovery_action) diagnostic formatter.

use crate::models::{ContractInfo, DiagnosticItem, DiffInfo, RunReport, TamperViolation};

fn truncate_text(text: &str, limit: usize) -> (String, bool) {
    if text.len() <= limit {
        return (text.to_string(), false);
    }
    if limit <= 16 {
        return (text.chars().take(limit).collect(), true);
    }
    let keep: String = text.chars().take(limit - 15).collect();
    (format!("{keep}... [truncated]"), true)
}

#[derive(Debug, Clone)]
pub struct RawFailure {
    pub nodeid: String,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub summary: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub detail: Option<String>,
}

pub fn bound_diagnostics(items: Vec<DiagnosticItem>, max_chars: usize) -> (Vec<DiagnosticItem>, bool) {
    if max_chars == 0 {
        return (Vec::new(), !items.is_empty());
    }
    let mut kept = Vec::new();
    let mut used = 0usize;
    let mut truncated_any = false;

    for item in items {
        let len = item.to_json().to_canonical_string().len();
        if used + len <= max_chars {
            used += len;
            kept.push(item);
            continue;
        }
        if kept.is_empty() {
            let remaining = max_chars.saturating_sub(260).max(120);
            let (detail, _) = truncate_text(item.diff.detail.as_deref().unwrap_or(""), remaining / 2);
            kept.push(DiagnosticItem {
                contract: ContractInfo {
                    nodeid: item.contract.nodeid.chars().take(120).collect(),
                    file: item.contract.file,
                    line: item.contract.line,
                    category: item.contract.category,
                    summary: item.contract.summary.chars().take(120).collect(),
                },
                diff: DiffInfo {
                    expected: item.diff.expected.map(|s| s.chars().take(80).collect()),
                    actual: item.diff.actual.map(|s| s.chars().take(80).collect()),
                    detail: if detail.is_empty() { None } else { Some(detail) },
                    truncated: true,
                },
                recovery_action: item.recovery_action.chars().take(200).collect(),
            });
        }
        truncated_any = true;
        break;
    }

    (kept, truncated_any)
}

pub fn build_failure_diagnostics(
    raw_failures: &[RawFailure],
    max_chars: usize,
) -> (Vec<DiagnosticItem>, bool) {
    let items: Vec<DiagnosticItem> = raw_failures
        .iter()
        .map(|fail| {
            let file_label = fail
                .file
                .as_deref()
                .unwrap_or_else(|| fail.nodeid.split("::").next().unwrap_or(&fail.nodeid));
            let (detail, truncated) =
                truncate_text(fail.detail.as_deref().unwrap_or(&fail.summary), 800);
            DiagnosticItem {
                contract: ContractInfo {
                    nodeid: fail.nodeid.clone(),
                    file: fail.file.clone(),
                    line: fail.line,
                    category: "CONTRACT_FAILURE".to_string(),
                    summary: fail.summary.chars().take(240).collect(),
                },
                diff: DiffInfo {
                    expected: fail.expected.clone(),
                    actual: fail.actual.clone(),
                    detail: if detail.is_empty() { None } else { Some(detail) },
                    truncated,
                },
                recovery_action: format!(
                    "Run `cargo rigproof run --focus {}` while fixing the implementation. {} is sealed: do not modify tests; fix implementation code and verify with a full `cargo rigproof run`.",
                    fail.nodeid, file_label
                ),
            }
        })
        .collect();
    bound_diagnostics(items, max_chars)
}

pub fn build_tamper_diagnostics(
    violations: &[TamperViolation],
    max_chars: usize,
) -> (Vec<DiagnosticItem>, bool) {
    let items: Vec<DiagnosticItem> = violations
        .iter()
        .map(|v| {
            let recovery_cmd = v
                .recovery_command
                .as_deref()
                .unwrap_or("cargo rigproof verify");
            let (detail, truncated) =
                truncate_text(v.detail.as_deref().unwrap_or(&v.message), 400);
            DiagnosticItem {
                contract: ContractInfo {
                    nodeid: v.path.clone().unwrap_or_else(|| v.code.clone()),
                    file: v.path.clone(),
                    line: None,
                    category: "TAMPER_DETECTED".to_string(),
                    summary: format!("[{}] {}", v.code, v.message)
                        .chars()
                        .take(240)
                        .collect(),
                },
                diff: DiffInfo {
                    expected: Some("Intact sealed contract & clean runtime".to_string()),
                    actual: Some(v.code.clone()),
                    detail: if detail.is_empty() { None } else { Some(detail) },
                    truncated,
                },
                recovery_action: format!(
                    "Violation `{}` detected. Revert unauthorized changes with: `{}` and then run `cargo rigproof verify`.",
                    v.code, recovery_cmd
                ),
            }
        })
        .collect();
    bound_diagnostics(items, max_chars)
}

pub fn format_diagnostics_text(report: &RunReport, max_chars: usize) -> String {
    let mut lines = vec![
        format!(
            "STATUS: {} (exit_code={}, mode={}, partial_run={}, certified_pass={})",
            report.status, report.exit_code, report.mode, report.partial_run, report.certified_pass
        ),
        format!(
            "SUMMARY: passed={} failed={} skipped={} errors={} duration_ms={}",
            report.summary.passed,
            report.summary.failed,
            report.summary.skipped,
            report.summary.errors,
            report.summary.duration_ms
        ),
    ];
    if let Some(n) = &report.notice {
        lines.push(format!("NOTICE: {n}"));
    }
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        lines.push(format!(
            "\n[{}] CONTRACT ({}): {}",
            idx + 1,
            diag.contract.category,
            diag.contract.nodeid
        ));
        lines.push(format!("    summary: {}", diag.contract.summary));
        if let Some(d) = &diag.diff.detail {
            lines.push(format!("    diff.detail:   {d}"));
        }
        lines.push(format!("    recovery_action: {}", diag.recovery_action));
    }
    let rendered = lines.join("\n");
    truncate_text(&rendered, max_chars).0
}
