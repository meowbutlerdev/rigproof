"""Token-bounded 3-element (contract / diff / recovery_action) diagnostic formatter."""

from __future__ import annotations

import re
from typing import Any

from pytest_rigproof.models import (
    ContractInfo,
    DiagnosticItem,
    DiffInfo,
    RunReport,
    TamperViolation,
)

_ASSERT_EQ_RE = re.compile(r"assert\s+(.+?)\s*(==|!=|<=|>=|<|>|is|in)\s*(.+)$")


def _truncate_text(text: str, limit: int) -> tuple[str, bool]:
    """Safely truncate text to limit chars, returning (text, was_truncated)."""
    if len(text) <= limit:
        return text, False
    if limit <= 16:
        return text[:limit], True
    keep = limit - 15
    return f"{text[:keep]}... [truncated]", True


def _extract_diff(summary: str, longrepr: str, field_budget: int = 400) -> DiffInfo:
    """Extract minimal structured expected/actual diff from pytest failure output."""
    expected: str | None = None
    actual: str | None = None
    truncated = False

    # Try parsing `assert <actual> == <expected>` from E-lines.
    e_lines = [
        ln.strip()[2:].strip() for ln in longrepr.splitlines() if ln.strip().startswith("E ")
    ]
    for line in e_lines:
        match = _ASSERT_EQ_RE.search(line)
        if match:
            raw_actual, _op, raw_expected = match.group(1), match.group(2), match.group(3)
            actual, t1 = _truncate_text(raw_actual.strip(), field_budget)
            expected, t2 = _truncate_text(raw_expected.strip(), field_budget)
            truncated = t1 or t2
            break

    detail_source = "\n".join(e_lines[:8]) if e_lines else (summary or longrepr)
    detail_text, t3 = _truncate_text(detail_source.strip(), field_budget * 2)
    truncated = truncated or t3

    return DiffInfo(
        expected=expected,
        actual=actual,
        detail=detail_text or None,
        truncated=truncated,
    )


def build_failure_diagnostics(
    raw_failures: list[dict[str, Any]],
    max_chars: int = 4000,
) -> tuple[list[DiagnosticItem], bool]:
    """Build bounded 3-element DiagnosticItems for normal contract failures."""
    items: list[DiagnosticItem] = []
    for fail in raw_failures:
        nodeid = str(fail.get("nodeid", "<unknown>"))
        file_path = fail.get("file")
        line_no = fail.get("line")
        summary = str(fail.get("summary") or "Test contract assertion failed.")
        longrepr = str(fail.get("longrepr") or "")

        diff = _extract_diff(summary, longrepr)
        sealed_label = file_path or nodeid.split("::", 1)[0]
        recovery = (
            f"Run `rigproof run --focus {nodeid}` while fixing the implementation. "
            f"{sealed_label} is sealed: do not modify tests; fix implementation code "
            "and verify with a full `rigproof run`."
        )

        items.append(
            DiagnosticItem(
                contract=ContractInfo(
                    nodeid=nodeid,
                    file=str(file_path) if file_path is not None else None,
                    line=int(line_no) if line_no is not None else None,
                    category="CONTRACT_FAILURE",
                    summary=summary[:240],
                ),
                diff=diff,
                recovery_action=recovery,
            )
        )

    return bound_diagnostics(items, max_chars=max_chars)


def build_tamper_diagnostics(
    violations: list[TamperViolation],
    max_chars: int = 4000,
) -> tuple[list[DiagnosticItem], bool]:
    """Build bounded 3-element DiagnosticItems for tamper violations."""
    items: list[DiagnosticItem] = []
    for v in violations:
        recovery_cmd = v.recovery_command or "rigproof verify"
        recovery = (
            f"Violation `{v.code}` detected. Revert unauthorized changes with: "
            f"`{recovery_cmd}` and then run `rigproof verify`."
        )
        detail_text, truncated = _truncate_text(v.detail or v.message, 400)
        items.append(
            DiagnosticItem(
                contract=ContractInfo(
                    nodeid=v.path or v.code,
                    file=v.path,
                    line=None,
                    category="TAMPER_DETECTED",
                    summary=f"[{v.code}] {v.message}"[:240],
                ),
                diff=DiffInfo(
                    expected="Intact sealed contract & clean runtime",
                    actual=v.code,
                    detail=detail_text,
                    truncated=truncated,
                ),
                recovery_action=recovery,
            )
        )

    return bound_diagnostics(items, max_chars=max_chars)


def bound_diagnostics(
    items: list[DiagnosticItem],
    max_chars: int = 4000,
) -> tuple[list[DiagnosticItem], bool]:
    """Enforce a strict character budget across serialized DiagnosticItems."""
    if max_chars <= 0:
        return [], bool(items)

    kept: list[DiagnosticItem] = []
    used = 0
    truncated_any = False

    for item in items:
        serialized_len = len(item.model_dump_json())
        if used + serialized_len <= max_chars:
            kept.append(item)
            used += serialized_len
            continue

        # If not even one item fits yet, trim its diff fields to fit budget.
        if not kept:
            remaining = max(120, max_chars - 260)
            trimmed_detail, _ = _truncate_text(item.diff.detail or "", remaining // 2)
            trimmed = DiagnosticItem(
                contract=ContractInfo(
                    nodeid=item.contract.nodeid[:120],
                    file=item.contract.file,
                    line=item.contract.line,
                    category=item.contract.category,
                    summary=item.contract.summary[:120],
                ),
                diff=DiffInfo(
                    expected=(item.diff.expected[:80] if item.diff.expected is not None else None),
                    actual=(item.diff.actual[:80] if item.diff.actual is not None else None),
                    detail=trimmed_detail or None,
                    truncated=True,
                ),
                recovery_action=item.recovery_action[:200],
            )
            if len(trimmed.model_dump_json()) <= max_chars:
                kept.append(trimmed)
        truncated_any = True
        break

    return kept, truncated_any


def format_diagnostics_text(report: RunReport, max_chars: int = 4000) -> str:
    """Render a compact human/agent-readable 3-element diagnostic block within max_chars."""
    lines: list[str] = [
        f"STATUS: {report.status} (exit_code={report.exit_code}, mode={report.mode}, "
        f"partial_run={report.partial_run}, certified_pass={report.certified_pass})",
        f"SUMMARY: passed={report.summary.passed} failed={report.summary.failed} "
        f"skipped={report.summary.skipped} errors={report.summary.errors} "
        f"duration_ms={report.summary.duration_ms}",
    ]
    if report.notice:
        lines.append(f"NOTICE: {report.notice}")

    for idx, diag in enumerate(report.diagnostics, start=1):
        loc = diag.contract.file or ""
        if diag.contract.line is not None:
            loc = f"{loc}:{diag.contract.line}"
        lines.append(f"\n[{idx}] CONTRACT ({diag.contract.category}): {diag.contract.nodeid}")
        if loc:
            lines.append(f"    location: {loc}")
        lines.append(f"    summary: {diag.contract.summary}")
        if diag.diff.expected is not None or diag.diff.actual is not None:
            lines.append(f"    diff.expected: {diag.diff.expected}")
            lines.append(f"    diff.actual:   {diag.diff.actual}")
        if diag.diff.detail:
            lines.append(f"    diff.detail:   {diag.diff.detail}")
        if diag.diff.truncated:
            lines.append("    diff.truncated: true")
        lines.append(f"    recovery_action: {diag.recovery_action}")

    if report.diagnostics_truncated:
        lines.append("\n[diagnostics truncated to stay within max_chars budget]")

    rendered = "\n".join(lines)
    if len(rendered) > max_chars:
        rendered, _ = _truncate_text(rendered, max_chars)
    return rendered
