/** Token-bounded 3-element (contract / diff / recovery_action) diagnostic formatter. */

import type { DiagnosticItem, RunReport, TamperViolation } from "../models.ts";

function truncateText(text: string, limit: number): { text: string; truncated: boolean } {
  if (text.length <= limit) {
    return { text, truncated: false };
  }
  if (limit <= 16) {
    return { text: text.slice(0, limit), truncated: true };
  }
  return { text: `${text.slice(0, limit - 15)}... [truncated]`, truncated: true };
}

export interface RawFailure {
  nodeid: string;
  file?: string | null;
  line?: number | null;
  summary?: string;
  expected?: string | null;
  actual?: string | null;
  detail?: string | null;
}

export function boundDiagnostics(
  items: DiagnosticItem[],
  maxChars = 4000,
): { items: DiagnosticItem[]; truncated: boolean } {
  if (maxChars <= 0) {
    return { items: [], truncated: items.length > 0 };
  }

  const kept: DiagnosticItem[] = [];
  let used = 0;
  let truncatedAny = false;

  for (const item of items) {
    const serializedLen = JSON.stringify(item).length;
    if (used + serializedLen <= maxChars) {
      kept.push(item);
      used += serializedLen;
      continue;
    }

    if (kept.length === 0) {
      const remaining = Math.max(120, maxChars - 260);
      const { text } = truncateText(item.diff.detail ?? "", Math.floor(remaining / 2));
      kept.push({
        contract: {
          ...item.contract,
          nodeid: item.contract.nodeid.slice(0, 120),
          summary: item.contract.summary.slice(0, 120),
        },
        diff: {
          expected: item.diff.expected !== null ? item.diff.expected.slice(0, 80) : null,
          actual: item.diff.actual !== null ? item.diff.actual.slice(0, 80) : null,
          detail: text || null,
          truncated: true,
        },
        recovery_action: item.recovery_action.slice(0, 200),
      });
    }
    truncatedAny = true;
    break;
  }

  return { items: kept, truncated: truncatedAny };
}

export function buildFailureDiagnostics(
  rawFailures: readonly RawFailure[],
  maxChars = 4000,
): { items: DiagnosticItem[]; truncated: boolean } {
  const items: DiagnosticItem[] = rawFailures.map((fail) => {
    const fileLabel = fail.file ?? fail.nodeid.split("::", 1)[0] ?? fail.nodeid;
    const { text: detail, truncated } = truncateText(
      fail.detail ?? fail.summary ?? "Test contract assertion failed.",
      800,
    );
    return {
      contract: {
        nodeid: fail.nodeid,
        file: fail.file ?? null,
        line: fail.line ?? null,
        category: "CONTRACT_FAILURE",
        summary: (fail.summary ?? "Test contract assertion failed.").slice(0, 240),
      },
      diff: {
        expected: fail.expected ?? null,
        actual: fail.actual ?? null,
        detail: detail || null,
        truncated,
      },
      recovery_action:
        `Run \`rigproof run --focus ${fail.nodeid}\` while fixing the implementation. ` +
        `${fileLabel} is sealed: do not modify tests; fix implementation code ` +
        "and verify with a full `rigproof run`.",
    };
  });
  return boundDiagnostics(items, maxChars);
}

export function buildTamperDiagnostics(
  violations: readonly TamperViolation[],
  maxChars = 4000,
): { items: DiagnosticItem[]; truncated: boolean } {
  const items: DiagnosticItem[] = violations.map((v) => {
    const recoveryCmd = v.recovery_command ?? "rigproof verify";
    const { text: detail, truncated } = truncateText(v.detail ?? v.message, 400);
    return {
      contract: {
        nodeid: v.path ?? v.code,
        file: v.path ?? null,
        line: null,
        category: "TAMPER_DETECTED",
        summary: `[${v.code}] ${v.message}`.slice(0, 240),
      },
      diff: {
        expected: "Intact sealed contract & clean runtime",
        actual: v.code,
        detail: detail || null,
        truncated,
      },
      recovery_action:
        `Violation \`${v.code}\` detected. Revert unauthorized changes with: ` +
        `\`${recoveryCmd}\` and then run \`rigproof verify\`.`,
    };
  });
  return boundDiagnostics(items, maxChars);
}

export function formatDiagnosticsText(report: RunReport, maxChars = 4000): string {
  const lines: string[] = [
    `STATUS: ${report.status} (exit_code=${report.exit_code}, mode=${report.mode}, ` +
      `partial_run=${report.partial_run}, certified_pass=${report.certified_pass})`,
    `SUMMARY: passed=${report.summary.passed} failed=${report.summary.failed} ` +
      `skipped=${report.summary.skipped} errors=${report.summary.errors} ` +
      `duration_ms=${report.summary.duration_ms}`,
  ];
  if (report.notice) {
    lines.push(`NOTICE: ${report.notice}`);
  }

  report.diagnostics.forEach((diag, idx) => {
    let loc = diag.contract.file ?? "";
    if (diag.contract.line !== null) {
      loc = `${loc}:${diag.contract.line}`;
    }
    lines.push(`\n[${idx + 1}] CONTRACT (${diag.contract.category}): ${diag.contract.nodeid}`);
    if (loc) lines.push(`    location: ${loc}`);
    lines.push(`    summary: ${diag.contract.summary}`);
    if (diag.diff.expected !== null || diag.diff.actual !== null) {
      lines.push(`    diff.expected: ${diag.diff.expected}`);
      lines.push(`    diff.actual:   ${diag.diff.actual}`);
    }
    if (diag.diff.detail) {
      lines.push(`    diff.detail:   ${diag.diff.detail}`);
    }
    if (diag.diff.truncated) {
      lines.push("    diff.truncated: true");
    }
    lines.push(`    recovery_action: ${diag.recovery_action}`);
  });

  if (report.diagnostics_truncated) {
    lines.push("\n[diagnostics truncated to stay within max_chars budget]");
  }

  const rendered = lines.join("\n");
  return truncateText(rendered, maxChars).text;
}
