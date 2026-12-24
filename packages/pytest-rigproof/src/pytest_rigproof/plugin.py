"""Pytest plugin for pytest-rigproof: collection inspection and runtime integrity guard."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

import pytest

ACTIVE_ENV = "_RIGPROOF_ACTIVE"
NONCE_ENV = "_RIGPROOF_NONCE"
RECEIPT_ENV = "_RIGPROOF_RECEIPT"
COLLECT_OUTPUT_ENV = "_RIGPROOF_COLLECT_OUTPUT"


def _is_marker_skip(item: pytest.Item) -> bool:
    """Return True if an item is statically marked as skipped at collection time."""
    if item.get_closest_marker("skip") is not None:
        return True
    for marker in item.iter_markers(name="skipif"):
        if marker.args:
            cond = marker.args[0]
            if isinstance(cond, bool) and cond:
                return True
            if isinstance(cond, str):
                try:
                    if bool(eval(cond, {"__builtins__": {}}, {})):
                        return True
                except Exception:
                    pass
    return False


def compute_receipt_hmac(
    nonce: str,
    passed_nodeids: list[str],
    failed_nodeids: list[str],
    skipped_nodeids: list[str],
    error_nodeids: list[str],
    exitstatus: int,
) -> str:
    """Compute HMAC-SHA256 completion receipt over canonical run outcomes."""
    payload = {
        "passed_nodeids": sorted(passed_nodeids),
        "failed_nodeids": sorted(failed_nodeids),
        "skipped_nodeids": sorted(skipped_nodeids),
        "error_nodeids": sorted(error_nodeids),
        "exitstatus": exitstatus,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(nonce.encode("utf-8"), raw, hashlib.sha256).hexdigest()


class _RigproofCollectorPlugin:
    """Lightweight collector hook used only during `rigproof seal`."""

    def __init__(self, output_path: Path) -> None:
        self._output_path = output_path

    def pytest_collection_modifyitems(
        self,
        session: pytest.Session,
        config: pytest.Config,
        items: list[pytest.Item],
    ) -> None:
        del session, config
        nodeids = [item.nodeid for item in items]
        baseline_skipped = [item.nodeid for item in items if _is_marker_skip(item)]
        payload = {
            "nodeids": nodeids,
            "baseline_skipped": baseline_skipped,
        }
        self._output_path.parent.mkdir(parents=True, exist_ok=True)
        self._output_path.write_text(json.dumps(payload), encoding="utf-8")


class _RigproofGuardPlugin:
    """Runtime guard active only when launched by pytest-rigproof executor."""

    def __init__(self, nonce: str, receipt_path: Path) -> None:
        self._nonce = nonce
        self._receipt_path = receipt_path
        self._collected_nodeids: list[str] = []
        self._passed_nodeids: set[str] = set()
        self._failed_nodeids: set[str] = set()
        self._skipped_nodeids: set[str] = set()
        self._error_nodeids: set[str] = set()
        self._failures: list[dict[str, Any]] = []

    def pytest_collection_modifyitems(
        self,
        session: pytest.Session,
        config: pytest.Config,
        items: list[pytest.Item],
    ) -> None:
        del session, config
        self._collected_nodeids = [item.nodeid for item in items]

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        nodeid = report.nodeid
        if report.when == "call":
            if report.passed:
                self._passed_nodeids.add(nodeid)
            elif report.failed:
                self._failed_nodeids.add(nodeid)
                self._record_failure(report)
            elif report.skipped:
                self._skipped_nodeids.add(nodeid)
        elif report.when == "setup":
            if report.skipped:
                self._skipped_nodeids.add(nodeid)
            elif report.failed:
                self._error_nodeids.add(nodeid)
                self._record_failure(report)
        elif report.when == "teardown" and report.failed:
            self._error_nodeids.add(nodeid)
            self._record_failure(report)

    def _record_failure(self, report: pytest.TestReport) -> None:
        file_path: str | None = None
        line_no: int | None = None
        if report.location:
            file_path = str(report.location[0])
            line_no = int(report.location[1]) + 1 if report.location[1] is not None else None

        longrepr_text = ""
        if report.longrepr is not None:
            longrepr_text = str(report.longreprtext or report.longrepr)

        summary_line = ""
        for line in reversed(longrepr_text.splitlines()):
            stripped = line.strip()
            if stripped.startswith("E "):
                summary_line = stripped[2:].strip()
                break
        if not summary_line and longrepr_text:
            lines = [ln.strip() for ln in longrepr_text.splitlines() if ln.strip()]
            summary_line = lines[-1] if lines else "Test failed"

        self._failures.append(
            {
                "nodeid": report.nodeid,
                "when": report.when,
                "file": file_path,
                "line": line_no,
                "summary": summary_line[:400],
                "longrepr": longrepr_text[:4000],
            }
        )

    def pytest_sessionfinish(
        self, session: pytest.Session, exitstatus: int | pytest.ExitCode
    ) -> None:
        del session
        code = int(exitstatus)
        passed = sorted(self._passed_nodeids)
        failed = sorted(self._failed_nodeids)
        skipped = sorted(self._skipped_nodeids)
        errors = sorted(self._error_nodeids)

        signature = compute_receipt_hmac(
            self._nonce,
            passed_nodeids=passed,
            failed_nodeids=failed,
            skipped_nodeids=skipped,
            error_nodeids=errors,
            exitstatus=code,
        )

        receipt = {
            "collected_nodeids": sorted(set(self._collected_nodeids)),
            "passed_nodeids": passed,
            "failed_nodeids": failed,
            "skipped_nodeids": skipped,
            "error_nodeids": errors,
            "exitstatus": code,
            "failures": self._failures,
            "hmac_sha256": signature,
        }
        self._receipt_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._receipt_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(receipt), encoding="utf-8")
        tmp.replace(self._receipt_path)


def pytest_configure(config: pytest.Config) -> None:
    """Activate guard or collector only when controlled by pytest-rigproof."""
    collect_out = os.environ.pop(COLLECT_OUTPUT_ENV, "").strip()
    if collect_out:
        config.pluginmanager.register(
            _RigproofCollectorPlugin(Path(collect_out)), "rigproof_collect"
        )

    active = os.environ.pop(ACTIVE_ENV, "").strip()
    nonce = os.environ.pop(NONCE_ENV, "").strip()
    receipt_path = os.environ.pop(RECEIPT_ENV, "").strip()
    if active == "1" and nonce and receipt_path:
        config.pluginmanager.register(
            _RigproofGuardPlugin(nonce=nonce, receipt_path=Path(receipt_path)),
            "rigproof_runtime_guard",
        )
