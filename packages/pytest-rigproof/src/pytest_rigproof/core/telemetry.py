"""Conflict-free per-run JSONL audit telemetry with SHA-256 hash chaining."""

from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pytest_rigproof.config import RigproofConfig, load_config
from pytest_rigproof.models import (
    AuditRecord,
    RunReport,
    RunSummary,
    TamperViolation,
    VerificationResult,
)
from pytest_rigproof.runner.executor import generate_run_id


def compute_record_sha256(record: AuditRecord) -> str:
    """Compute canonical SHA-256 hash for an AuditRecord (excluding record_sha256)."""
    payload = record.model_dump(exclude={"record_sha256"})
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(raw).hexdigest()


def verify_record_sha256(record: AuditRecord) -> bool:
    """Verify an AuditRecord's self-hash using constant-time comparison."""
    if not record.record_sha256:
        return False
    expected = compute_record_sha256(record)
    return hmac.compare_digest(record.record_sha256.encode("utf-8"), expected.encode("utf-8"))


def _read_git_head_direct(project_root: Path) -> str | None:
    """Resolve short HEAD commit SHA directly from .git without spawning git."""
    current = project_root.resolve()
    git_dir: Path | None = None
    for candidate in (current, *current.parents):
        dot_git = candidate / ".git"
        if dot_git.is_dir():
            git_dir = dot_git
            break
        if dot_git.is_file():
            try:
                text = dot_git.read_text(encoding="utf-8").strip()
                if text.startswith("gitdir:"):
                    raw_target = text.split(":", 1)[1].strip()
                    target = Path(raw_target)
                    git_dir = target if target.is_absolute() else (candidate / target).resolve()
                    break
            except OSError:
                return None

    if git_dir is None or not git_dir.is_dir():
        return None

    head_file = git_dir / "HEAD"
    if not head_file.is_file():
        return None

    try:
        head_content = head_file.read_text(encoding="utf-8").strip()
    except OSError:
        return None

    if head_content.startswith("ref:"):
        ref_name = head_content.split(":", 1)[1].strip()
        ref_file = git_dir / ref_name
        if ref_file.is_file():
            try:
                sha = ref_file.read_text(encoding="utf-8").strip()
                return sha[:7] if len(sha) >= 7 else None
            except OSError:
                return None
        packed_refs = git_dir / "packed-refs"
        if packed_refs.is_file():
            try:
                for line in packed_refs.read_text(encoding="utf-8").splitlines():
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", "^")):
                        continue
                    parts = stripped.split(None, 1)
                    if len(parts) == 2 and parts[1] == ref_name and len(parts[0]) >= 7:
                        return parts[0][:7]
            except OSError:
                return None
        return None

    return head_content[:7] if len(head_content) >= 7 else None


def get_git_head(project_root: Path) -> str | None:
    """Return short git HEAD commit SHA if inside a git repository, else None."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            check=False,
            timeout=3,
        )
        if proc.returncode == 0:
            head = proc.stdout.strip()
            if head:
                return head
    except (OSError, subprocess.SubprocessError):
        pass
    return _read_git_head_direct(project_root)


def _events_dir(project_root: Path, config: RigproofConfig | None = None) -> Path:
    cfg = config or load_config(project_root)
    return project_root / cfg.events_dir


def _latest_record_hash(events_dir: Path) -> str | None:
    """Return the record_sha256 of the chronologically latest event for hash chaining."""
    if not events_dir.is_dir():
        return None
    latest_ts = ""
    latest_hash: str | None = None
    for path in events_dir.glob("*.jsonl"):
        try:
            lines = [
                ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()
            ]
            for line in lines:
                rec = AuditRecord.model_validate_json(line)
                if rec.record_sha256 and rec.timestamp_utc >= latest_ts:
                    latest_ts = rec.timestamp_utc
                    latest_hash = rec.record_sha256
        except (OSError, ValueError):
            continue
    return latest_hash


def write_audit_record(
    project_root: Path,
    record: AuditRecord,
    config: RigproofConfig | None = None,
) -> Path:
    """Finalize hash chain and write a per-run conflict-free JSONL event file."""
    ev_dir = _events_dir(project_root, config)
    ev_dir.mkdir(parents=True, exist_ok=True)

    if record.prev_record_sha256 is None:
        record.prev_record_sha256 = _latest_record_hash(ev_dir)
    if record.git_head is None:
        record.git_head = get_git_head(project_root)
    record.record_sha256 = compute_record_sha256(record)

    out_path = ev_dir / f"{record.run_id}.jsonl"
    out_path.write_text(record.model_dump_json() + "\n", encoding="utf-8")
    return out_path


def record_run_event(
    project_root: Path,
    report: RunReport,
    command: str,
    config: RigproofConfig | None = None,
) -> Path:
    """Convert a RunReport to an AuditRecord and persist it."""
    record = AuditRecord(
        run_id=report.run_id,
        timestamp_utc=report.timestamp_utc,
        command=command,
        mode=report.mode,
        status=report.status,
        partial_run=report.partial_run,
        certified_pass=report.certified_pass,
        tamper_violations=report.tamper_violations,
        summary=report.summary,
        failed_nodeids=report.failed_nodeids,
        manifest_sha256=report.manifest_sha256,
    )
    return write_audit_record(project_root, record, config=config)


def record_verify_event(
    project_root: Path,
    verification: VerificationResult,
    command: str = "rigproof verify",
    config: RigproofConfig | None = None,
) -> Path:
    """Convert a VerificationResult to an AuditRecord and persist it."""
    now = datetime.now(UTC)
    record = AuditRecord(
        run_id=generate_run_id(now),
        timestamp_utc=now.isoformat(),
        command=command,
        mode="verify",
        status="PASSED" if verification.ok else "TAMPER_DETECTED",
        partial_run=False,
        certified_pass=False,
        tamper_violations=verification.violations,
        summary=RunSummary(),
        manifest_sha256=verification.manifest_sha256,
    )
    return write_audit_record(project_root, record, config=config)


def record_seal_event(
    project_root: Path,
    *,
    ok: bool,
    manifest_sha256: str | None = None,
    violations: list[TamperViolation] | None = None,
    command: str = "rigproof seal",
    config: RigproofConfig | None = None,
) -> Path:
    """Record a seal/re-seal attempt (both allowed and blocked) in the audit trail."""
    now = datetime.now(UTC)
    record = AuditRecord(
        run_id=generate_run_id(now),
        timestamp_utc=now.isoformat(),
        command=command,
        mode="seal",
        status="PASSED" if ok else "TAMPER_DETECTED",
        partial_run=False,
        certified_pass=False,
        tamper_violations=list(violations or []),
        summary=RunSummary(),
        manifest_sha256=manifest_sha256,
    )
    return write_audit_record(project_root, record, config=config)


def load_audit_records(
    project_root: Path,
    *,
    last: int | None = None,
    config: RigproofConfig | None = None,
) -> tuple[list[AuditRecord], list[str]]:
    """Load all JSONL audit records in chronological order, returning (records, corrupted_files)."""
    ev_dir = _events_dir(project_root, config)
    if not ev_dir.is_dir():
        return [], []

    entries: list[tuple[AuditRecord, str]] = []
    corrupted: list[str] = []

    for path in sorted(ev_dir.glob("*.jsonl")):
        try:
            lines = [
                ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()
            ]
            for line in lines:
                rec = AuditRecord.model_validate_json(line)
                if not verify_record_sha256(rec) and path.name not in corrupted:
                    corrupted.append(path.name)
                entries.append((rec, path.name))
        except (OSError, ValueError):
            if path.name not in corrupted:
                corrupted.append(path.name)

    entries.sort(key=lambda item: (item[0].timestamp_utc, item[0].run_id))

    expected_prev: str | None = None
    for rec, fname in entries:
        if expected_prev is None:
            if rec.prev_record_sha256 is not None and fname not in corrupted:
                corrupted.append(fname)
        else:
            if (
                rec.prev_record_sha256 is None
                or not hmac.compare_digest(
                    rec.prev_record_sha256.encode("utf-8"), expected_prev.encode("utf-8")
                )
            ) and fname not in corrupted:
                corrupted.append(fname)
        expected_prev = rec.record_sha256

    records = [rec for rec, _ in entries]

    if last is not None and last > 0:
        return records[-last:], corrupted
    return records, corrupted


def summarize_audit(
    project_root: Path,
    *,
    last: int = 20,
    config: RigproofConfig | None = None,
) -> dict[str, Any]:
    """Build a reviewer-friendly summary over the audit trail."""
    all_records, corrupted = load_audit_records(project_root, last=None, config=config)
    recent = all_records[-last:] if last > 0 else all_records

    run_records = [r for r in all_records if r.mode in ("full", "focus")]
    seal_events = sum(1 for r in all_records if r.mode == "seal")
    tamper_count = sum(1 for r in all_records if r.status == "TAMPER_DETECTED")
    passed_runs = sum(1 for r in run_records if r.status == "PASSED")
    failed_runs = sum(1 for r in run_records if r.status == "FAILED")

    last_run = run_records[-1] if run_records else None
    return {
        "total_events": len(all_records),
        "total_runs": len(run_records),
        "seal_events": seal_events,
        "passed_runs": passed_runs,
        "failed_runs": failed_runs,
        "tamper_attempts": tamper_count,
        "last_run_status": last_run.status if last_run else None,
        "last_run_mode": last_run.mode if last_run else None,
        "last_run_certified_pass": last_run.certified_pass if last_run else False,
        "integrity_ok": len(corrupted) == 0,
        "corrupted_files": corrupted,
        "events": [r.model_dump() for r in recent],
    }
