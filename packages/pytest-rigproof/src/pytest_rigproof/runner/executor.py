"""Isolated subprocess test runner with Nonce completion proof and post-run re-verification."""

from __future__ import annotations

import hmac
import json
import secrets
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pytest_rigproof import EXIT_CONTRACT_FAILURE, EXIT_OK, EXIT_TAMPER_DETECTED
from pytest_rigproof.config import RigproofConfig, load_config
from pytest_rigproof.core.sanitizer import sanitize_environment, validate_extra_args
from pytest_rigproof.core.verifier import verify_sealed_files, verify_workspace
from pytest_rigproof.models import RunReport, RunSummary, TamperViolation
from pytest_rigproof.plugin import ACTIVE_ENV, NONCE_ENV, RECEIPT_ENV, compute_receipt_hmac
from pytest_rigproof.runner.diagnostics import (
    build_failure_diagnostics,
    build_tamper_diagnostics,
)


def generate_run_id(now: datetime | None = None) -> str:
    """Return a collision-free run ID of the form YYYYMMDDTHHMMSS_<8hex>."""
    ts = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%S")
    return f"{ts}_{uuid.uuid4().hex[:8]}"


def _verify_receipt(receipt_path: Path, run_nonce: str) -> tuple[dict[str, Any] | None, str | None]:
    """Read and HMAC-verify the completion receipt written by plugin.py."""
    if not receipt_path.is_file():
        return (
            None,
            "Completion receipt missing (pytest did not finish cleanly; possible os._exit).",
        )

    try:
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"Completion receipt unreadable or invalid JSON: {exc}"

    if not isinstance(data, dict):
        return None, "Completion receipt has invalid format."

    provided_sig = str(data.get("hmac_sha256", ""))
    expected_sig = compute_receipt_hmac(
        run_nonce,
        passed_nodeids=list(data.get("passed_nodeids", [])),
        failed_nodeids=list(data.get("failed_nodeids", [])),
        skipped_nodeids=list(data.get("skipped_nodeids", [])),
        error_nodeids=list(data.get("error_nodeids", [])),
        exitstatus=int(data.get("exitstatus", -1)),
    )
    if not provided_sig or not hmac.compare_digest(
        provided_sig.encode("utf-8"), expected_sig.encode("utf-8")
    ):
        return None, "Completion receipt HMAC verification failed (possible forged receipt)."

    return data, None


def execute_sealed_run(
    project_root: Path,
    *,
    manifest_path: Path | None = None,
    key_file: Path | None = None,
    focus: Sequence[str] = (),
    extra_args: Sequence[str] = (),
    max_chars: int = 4000,
    env: Mapping[str, str] | None = None,
    config: RigproofConfig | None = None,
    python_executable: str | None = None,
) -> RunReport:
    """Run pytest inside a tamper-evident sealed harness with pre/post verification."""
    started = time.monotonic()
    now = datetime.now(UTC)
    run_id = generate_run_id(now)
    timestamp_utc = now.isoformat()
    mode: Literal["full", "focus"] = "focus" if focus else "full"
    partial_run = mode == "focus"

    cfg = config or load_config(project_root)

    # 1. Sanitize flags & environment variables.
    flag_violations = validate_extra_args(extra_args)
    sanitized_env, env_violations = sanitize_environment(project_root, base_env=env)

    # 2. Pre-run manifest, HMAC, file hash, and untracked hook verification.
    verification, manifest = verify_workspace(
        project_root,
        manifest_path=manifest_path,
        key_file=key_file,
        env=env,
        config=cfg,
        post_run=False,
    )

    pre_violations: list[TamperViolation] = [
        *flag_violations,
        *env_violations,
        *verification.violations,
    ]
    if pre_violations or manifest is None:
        diagnostics, truncated = build_tamper_diagnostics(pre_violations, max_chars=max_chars)
        duration_ms = int((time.monotonic() - started) * 1000)
        return RunReport(
            run_id=run_id,
            timestamp_utc=timestamp_utc,
            mode=mode,
            partial_run=partial_run,
            certified_pass=False,
            status="TAMPER_DETECTED",
            exit_code=EXIT_TAMPER_DETECTED,
            summary=RunSummary(duration_ms=duration_ms),
            tamper_violations=pre_violations,
            diagnostics=diagnostics,
            diagnostics_truncated=truncated,
            manifest_sha256=verification.manifest_sha256,
        )

    # 3. Launch isolated pytest subprocess with per-run cryptographic nonce.
    run_nonce = secrets.token_hex(32)
    py_exec = python_executable or sys.executable
    runtime_violations: list[TamperViolation] = []
    receipt_data: dict[str, Any] | None = None

    with tempfile.TemporaryDirectory(prefix="rigproof_run_") as tmpdir:
        receipt_path = Path(tmpdir) / "receipt.json"
        proc_env = dict(sanitized_env)
        proc_env[ACTIVE_ENV] = "1"
        proc_env[NONCE_ENV] = run_nonce
        proc_env[RECEIPT_ENV] = str(receipt_path)

        cmd: list[str] = [py_exec, "-m", "pytest", *extra_args, *focus]
        proc = subprocess.run(
            cmd,
            cwd=str(project_root),
            env=proc_env,
            capture_output=True,
            text=True,
            check=False,
        )

        # 4. Verify completion nonce receipt (defends against os._exit(0) / sys.exit(0)).
        receipt_data, receipt_err = _verify_receipt(receipt_path, run_nonce)
        if receipt_err is not None or receipt_data is None:
            runtime_violations.append(
                TamperViolation(
                    code="TAMPER_PREMATURE_EXIT",
                    message="Pytest terminated without a valid signed completion receipt.",
                    detail=receipt_err or "Missing completion receipt.",
                    recovery_command=(
                        "Remove any os._exit()/sys.exit() calls in code or tests and re-run "
                        "`rigproof run`."
                    ),
                )
            )

    # 5. Post-run SHA-256 & untracked hook re-verification (defends against runtime mutation).
    post_violations = verify_sealed_files(project_root, manifest, post_run=True)
    runtime_violations.extend(post_violations)

    passed_nodeids: list[str] = []
    failed_nodeids: list[str] = []
    skipped_nodeids: list[str] = []
    error_nodeids: list[str] = []
    raw_failures: list[dict[str, Any]] = []

    if receipt_data is not None:
        passed_nodeids = list(receipt_data.get("passed_nodeids", []))
        failed_nodeids = list(receipt_data.get("failed_nodeids", []))
        skipped_nodeids = list(receipt_data.get("skipped_nodeids", []))
        error_nodeids = list(receipt_data.get("error_nodeids", []))
        raw_failures = list(receipt_data.get("failures", []))

        executed_set = (
            set(passed_nodeids) | set(failed_nodeids) | set(skipped_nodeids) | set(error_nodeids)
        )

        # 6. Full-run completeness check against manifest.expected_nodeids.
        if mode == "full":
            missing = sorted(set(manifest.expected_nodeids) - executed_set)
            if missing:
                preview = ", ".join(missing[:5])
                more = f" (+{len(missing) - 5} more)" if len(missing) > 5 else ""
                runtime_violations.append(
                    TamperViolation(
                        code="TAMPER_MISSING_TESTS",
                        message=f"{len(missing)} expected sealed test(s) did not execute.",
                        detail=f"Missing nodeids: {preview}{more}",
                        recovery_command=(
                            "Run full `rigproof run` without filtering or deselecting tests."
                        ),
                    )
                )

        # 7. Unexpected runtime skip detection.
        baseline_skips = set(manifest.baseline_skipped_nodeids)
        unexpected_skips = sorted(set(skipped_nodeids) - baseline_skips)
        if unexpected_skips:
            preview = ", ".join(unexpected_skips[:5])
            more = f" (+{len(unexpected_skips) - 5} more)" if len(unexpected_skips) > 5 else ""
            runtime_violations.append(
                TamperViolation(
                    code="TAMPER_UNEXPECTED_SKIP",
                    message=f"Unexpected runtime skip detected on {len(unexpected_skips)} test(s).",
                    detail=f"Skipped nodeids not in baseline: {preview}{more}",
                    recovery_command=(
                        "Remove runtime pytest.skip() calls from implementation/tests and re-run "
                        "`rigproof run`."
                    ),
                )
            )

    duration_ms = int((time.monotonic() - started) * 1000)
    summary = RunSummary(
        passed=len(passed_nodeids),
        failed=len(failed_nodeids),
        skipped=len(skipped_nodeids),
        errors=len(error_nodeids),
        duration_ms=duration_ms,
    )

    if runtime_violations:
        diagnostics, truncated = build_tamper_diagnostics(runtime_violations, max_chars=max_chars)
        return RunReport(
            run_id=run_id,
            timestamp_utc=timestamp_utc,
            mode=mode,
            partial_run=partial_run,
            certified_pass=False,
            status="TAMPER_DETECTED",
            exit_code=EXIT_TAMPER_DETECTED,
            summary=summary,
            failed_nodeids=sorted(set(failed_nodeids) | set(error_nodeids)),
            tamper_violations=runtime_violations,
            diagnostics=diagnostics,
            diagnostics_truncated=truncated,
            manifest_sha256=verification.manifest_sha256,
        )

    all_failed = sorted(set(failed_nodeids) | set(error_nodeids))
    if all_failed or proc.returncode != 0:
        if not raw_failures and proc.returncode != 0:
            raw_failures = [
                {
                    "nodeid": focus[0] if focus else "<pytest>",
                    "file": None,
                    "line": None,
                    "summary": f"pytest exited with code {proc.returncode}",
                    "longrepr": (proc.stdout + "\n" + proc.stderr).strip()[:2000],
                }
            ]
        diagnostics, truncated = build_failure_diagnostics(raw_failures, max_chars=max_chars)
        return RunReport(
            run_id=run_id,
            timestamp_utc=timestamp_utc,
            mode=mode,
            partial_run=partial_run,
            certified_pass=False,
            status="FAILED",
            exit_code=EXIT_CONTRACT_FAILURE,
            summary=summary,
            failed_nodeids=all_failed,
            diagnostics=diagnostics,
            diagnostics_truncated=truncated,
            manifest_sha256=verification.manifest_sha256,
            notice=(
                "Partial --focus run failed. Fix implementation code, re-test with --focus, "
                "then run full `rigproof run`."
                if partial_run
                else None
            ),
        )

    notice = (
        "Partial --focus run passed (partial_run=true, NOT a certified full pass). "
        "Run full `rigproof run` for final verification."
        if partial_run
        else None
    )
    return RunReport(
        run_id=run_id,
        timestamp_utc=timestamp_utc,
        mode=mode,
        partial_run=partial_run,
        certified_pass=not partial_run,
        status="PASSED",
        exit_code=EXIT_OK,
        summary=summary,
        manifest_sha256=verification.manifest_sha256,
        notice=notice,
    )
