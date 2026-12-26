"""Milestone 4 tests: conflict-free JSONL telemetry, hash chain, and audit summary."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from pytest_rigproof.core.manifest import build_manifest, resolve_manifest_path, save_manifest
from pytest_rigproof.core.telemetry import (
    _read_git_head_direct,
    load_audit_records,
    record_run_event,
    summarize_audit,
)
from pytest_rigproof.runner.executor import execute_sealed_run


def test_per_run_jsonl_and_hash_chain(make_target_project: Callable[..., Path]) -> None:
    proj = make_target_project()
    save_manifest(build_manifest(proj), resolve_manifest_path(proj))

    # Run 1: clean full pass
    r1 = execute_sealed_run(proj, env={"PATH": "/usr/bin:/bin"})
    p1 = record_run_event(proj, r1, command="rigproof run")
    assert p1.is_file()
    assert p1.suffix == ".jsonl"

    # Run 2: tamper attempt via forbidden flag
    r2 = execute_sealed_run(proj, extra_args=["--snapshot-update"], env={"PATH": "/usr/bin:/bin"})
    p2 = record_run_event(proj, r2, command="rigproof run -- --snapshot-update")
    assert p2.is_file()
    assert p1.name != p2.name

    # Run 3: focus pass
    r3 = execute_sealed_run(
        proj, focus=["tests/test_calc.py::test_add"], env={"PATH": "/usr/bin:/bin"}
    )
    record_run_event(proj, r3, command="rigproof run --focus tests/test_calc.py::test_add")

    records, corrupted = load_audit_records(proj)
    assert corrupted == []
    assert len(records) == 3
    assert records[0].prev_record_sha256 is None
    assert records[1].prev_record_sha256 == records[0].record_sha256
    assert records[2].prev_record_sha256 == records[1].record_sha256

    summary = summarize_audit(proj, last=10)
    assert summary["total_runs"] == 3
    assert summary["tamper_attempts"] == 1
    assert summary["last_run_mode"] == "focus"
    assert summary["last_run_certified_pass"] is False
    assert summary["integrity_ok"] is True


def test_audit_detects_tampered_jsonl_record(make_target_project: Callable[..., Path]) -> None:
    proj = make_target_project()
    save_manifest(build_manifest(proj), resolve_manifest_path(proj))

    r1 = execute_sealed_run(proj, env={"PATH": "/usr/bin:/bin"})
    p1 = record_run_event(proj, r1, command="rigproof run")

    # Tamper with the stored JSONL status field without updating record_sha256
    data = json.loads(p1.read_text(encoding="utf-8"))
    data["status"] = "FAILED"
    p1.write_text(json.dumps(data) + "\n", encoding="utf-8")

    summary = summarize_audit(proj)
    assert summary["integrity_ok"] is False
    assert p1.name in summary["corrupted_files"]


def test_read_git_head_direct_fallback(tmp_path: Path) -> None:
    repo = tmp_path / "fake_repo"
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo / ".git" / "refs" / "heads" / "main").write_text(
        "c3ba5591234567890abcdef1234567890abcdef0\n", encoding="utf-8"
    )
    assert _read_git_head_direct(repo) == "c3ba559"

    # Detached HEAD fallback
    (repo / ".git" / "HEAD").write_text(
        "deadbeef1234567890abcdef1234567890abcdef\n", encoding="utf-8"
    )
    assert _read_git_head_direct(repo) == "deadbee"


def test_audit_handles_non_ascii_record_sha256_without_type_error(
    make_target_project: Callable[..., Path],
) -> None:
    proj = make_target_project()
    save_manifest(build_manifest(proj), resolve_manifest_path(proj))

    r1 = execute_sealed_run(proj, env={"PATH": "/usr/bin:/bin"})
    p1 = record_run_event(proj, r1, command="rigproof run")

    data = json.loads(p1.read_text(encoding="utf-8"))
    data["record_sha256"] = "비ASCII해시값"
    p1.write_text(json.dumps(data, ensure_ascii=False) + "\n", encoding="utf-8")

    summary = summarize_audit(proj)
    assert summary["integrity_ok"] is False
    assert p1.name in summary["corrupted_files"]
