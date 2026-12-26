"""Milestone 3 tests: isolated runner, focus mode, nonce receipt, and 3-element diagnostics."""

from __future__ import annotations

import textwrap
from collections.abc import Callable
from pathlib import Path

from pytest_rigproof import EXIT_CONTRACT_FAILURE, EXIT_OK, EXIT_TAMPER_DETECTED
from pytest_rigproof.core.manifest import build_manifest, resolve_manifest_path, save_manifest
from pytest_rigproof.runner.diagnostics import format_diagnostics_text
from pytest_rigproof.runner.executor import execute_sealed_run


def test_full_sealed_run_passes(make_target_project: Callable[..., Path]) -> None:
    proj = make_target_project()
    save_manifest(build_manifest(proj), resolve_manifest_path(proj))

    report = execute_sealed_run(proj, env={"PATH": "/usr/bin:/bin"})
    assert report.status == "PASSED"
    assert report.exit_code == EXIT_OK
    assert report.certified_pass is True
    assert report.partial_run is False
    assert report.summary.passed == 3
    assert report.summary.failed == 0


def test_contract_failure_produces_bounded_3_element_diagnostics(
    make_target_project: Callable[..., Path],
) -> None:
    proj = make_target_project()
    save_manifest(build_manifest(proj), resolve_manifest_path(proj))

    # Break implementation code (not tests!)
    (proj / "src" / "app" / "calc.py").write_text(
        textwrap.dedent(
            """\
            def add(a: int, b: int) -> int:
                return a + b


            def compute_tax(amount: float, rate: float = 0.1) -> float:
                return round(amount * rate, 2) + 99.0
            """
        ),
        encoding="utf-8",
    )

    report = execute_sealed_run(proj, max_chars=900, env={"PATH": "/usr/bin:/bin"})
    assert report.status == "FAILED"
    assert report.exit_code == EXIT_CONTRACT_FAILURE
    assert report.certified_pass is False
    assert "tests/test_calc.py::test_tax" in report.failed_nodeids
    assert len(report.diagnostics) >= 1

    first = report.diagnostics[0]
    assert first.contract.category == "CONTRACT_FAILURE"
    assert "test_calc.py" in first.contract.nodeid
    assert "rigproof run --focus" in first.recovery_action
    assert "sealed" in first.recovery_action.lower()

    rendered = format_diagnostics_text(report, max_chars=900)
    assert len(rendered) <= 900
    assert "CONTRACT" in rendered
    assert "recovery_action" in rendered


def test_focus_mode_marks_partial_run_not_certified(
    make_target_project: Callable[..., Path],
) -> None:
    proj = make_target_project()
    save_manifest(build_manifest(proj), resolve_manifest_path(proj))

    report = execute_sealed_run(
        proj,
        focus=["tests/test_calc.py::test_add"],
        env={"PATH": "/usr/bin:/bin"},
    )
    assert report.status == "PASSED"
    assert report.exit_code == EXIT_OK
    assert report.mode == "focus"
    assert report.partial_run is True
    assert report.certified_pass is False
    assert report.notice is not None
    assert "rigproof run" in report.notice
    assert report.summary.passed == 1


def test_missing_tests_via_k_filter_blocked_in_full_mode(
    make_target_project: Callable[..., Path],
) -> None:
    proj = make_target_project()
    save_manifest(build_manifest(proj), resolve_manifest_path(proj))

    report = execute_sealed_run(
        proj,
        extra_args=["-k", "test_add"],
        env={"PATH": "/usr/bin:/bin"},
    )
    assert report.status == "TAMPER_DETECTED"
    assert report.exit_code == EXIT_TAMPER_DETECTED
    assert any(v.code == "TAMPER_MISSING_TESTS" for v in report.tamper_violations)


def test_bound_diagnostics_enforces_small_max_chars_budget() -> None:
    from pytest_rigproof.runner.diagnostics import build_failure_diagnostics

    items, truncated = build_failure_diagnostics(
        [
            {
                "nodeid": "tests/test_calc.py::test_add",
                "file": "tests/test_calc.py",
                "line": 10,
                "summary": "AssertionError: assert 0 == 5",
                "longrepr": "E   assert 0 == 5",
            }
        ],
        max_chars=40,
    )
    assert items == []
    assert truncated is True
