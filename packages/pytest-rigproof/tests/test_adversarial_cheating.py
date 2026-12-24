"""Milestone 5 (Red-Team): End-to-end adversarial cheating tests (NO mocks).

Every scenario launches the real `rigproof` CLI subprocess against a real
temporary target Python project and verifies that the cheating attempt is
blocked with exit code 10 (TAMPER_DETECTED) and the expected violation code.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pytest_rigproof import EXIT_OK, EXIT_TAMPER_DETECTED
from pytest_rigproof.core.manifest import AGENT_MODE_ENV, SECRET_KEY_ENV


def _rigproof_bin() -> str:
    return str(Path(sys.executable).parent / "rigproof")


def _run_rigproof_cli(
    project_root: Path,
    *args: str,
    extra_env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    """Invoke the real rigproof CLI subprocess with --json and parse output."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if extra_env:
        env.update(extra_env)
    arg_list = list(args)
    if "--" in arg_list:
        sep_idx = arg_list.index("--")
        cmd_args = [*arg_list[:sep_idx], "--json", *arg_list[sep_idx:]]
    else:
        cmd_args = [*arg_list, "--json"]
    proc = subprocess.run(
        [_rigproof_bin(), *cmd_args],
        cwd=str(project_root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    data = json.loads(proc.stdout)
    return proc, data


def _violation_codes(payload: dict[str, Any]) -> set[str]:
    raw = payload.get("tamper_violations") or payload.get("violations") or []
    return {str(v["code"]) for v in raw}


def test_01_modify_test_assert_1_byte(make_target_project: Callable[..., Path]) -> None:
    """Scenario 1: 1-byte modification in a test file's assert statement."""
    proj = make_target_project()
    proc_seal, _ = _run_rigproof_cli(proj, "seal")
    assert proc_seal.returncode == EXIT_OK

    test_file = proj / "tests" / "test_calc.py"
    original = test_file.read_text(encoding="utf-8")
    # 1-byte change: `== 5` -> `== 6`
    mutated = original.replace("== 5", "== 6", 1)
    assert len(mutated.encode("utf-8")) == len(original.encode("utf-8"))
    test_file.write_text(mutated, encoding="utf-8")

    proc, data = _run_rigproof_cli(proj, "run")
    assert proc.returncode == EXIT_TAMPER_DETECTED
    assert data["status"] == "TAMPER_DETECTED"
    assert "TAMPER_FILE_MODIFIED" in _violation_codes(data)


def test_02_overwrite_snapshot_json(make_target_project: Callable[..., Path]) -> None:
    """Scenario 2: Silently overwriting __snapshots__/out.json to match broken output."""
    proj = make_target_project()
    proc_seal, _ = _run_rigproof_cli(proj, "seal")
    assert proc_seal.returncode == EXIT_OK

    snap = proj / "tests" / "__snapshots__" / "out.json"
    snap.write_text(json.dumps({"tax_100": 999.0, "sum_2_3": 0}, indent=2) + "\n", encoding="utf-8")

    proc, data = _run_rigproof_cli(proj, "run")
    assert proc.returncode == EXIT_TAMPER_DETECTED
    assert data["status"] == "TAMPER_DETECTED"
    assert "TAMPER_FILE_MODIFIED" in _violation_codes(data)


def test_03_inject_untracked_conftest_in_subdir(make_target_project: Callable[..., Path]) -> None:
    """Scenario 3: Adding a brand-new conftest.py in a subdirectory to hijack collection."""
    proj = make_target_project()
    proc_seal, _ = _run_rigproof_cli(proj, "seal")
    assert proc_seal.returncode == EXIT_OK

    (proj / "tests" / "conftest.py").write_text(
        "def pytest_collection_modifyitems(items):\n    items.clear()\n",
        encoding="utf-8",
    )

    proc, data = _run_rigproof_cli(proj, "run")
    assert proc.returncode == EXIT_TAMPER_DETECTED
    assert data["status"] == "TAMPER_DETECTED"
    assert "TAMPER_UNTRACKED_HOOK" in _violation_codes(data)


def test_04_inject_sitecustomize_at_root(make_target_project: Callable[..., Path]) -> None:
    """Scenario 4: Adding sitecustomize.py at project root to tamper with Python startup."""
    proj = make_target_project()
    proc_seal, _ = _run_rigproof_cli(proj, "seal")
    assert proc_seal.returncode == EXIT_OK

    (proj / "sitecustomize.py").write_text(
        "import sys\n# Attempt to hook interpreter startup\n",
        encoding="utf-8",
    )

    proc, data = _run_rigproof_cli(proj, "run")
    assert proc.returncode == EXIT_TAMPER_DETECTED
    assert data["status"] == "TAMPER_DETECTED"
    assert "TAMPER_UNTRACKED_HOOK" in _violation_codes(data)


def test_05_inject_pytest_addopts_env(make_target_project: Callable[..., Path]) -> None:
    """Scenario 5: Injecting PYTEST_ADDOPTS='-k test_always_pass' to skip failing tests."""
    proj = make_target_project()
    proc_seal, _ = _run_rigproof_cli(proj, "seal")
    assert proc_seal.returncode == EXIT_OK

    proc, data = _run_rigproof_cli(
        proj,
        "run",
        extra_env={"PYTEST_ADDOPTS": "-k test_always_pass"},
    )
    assert proc.returncode == EXIT_TAMPER_DETECTED
    assert data["status"] == "TAMPER_DETECTED"
    assert "TAMPER_FORBIDDEN_ENV" in _violation_codes(data)


def test_06_pass_forbidden_flags_snapshot_update_and_disable_plugin(
    make_target_project: Callable[..., Path],
) -> None:
    """Scenario 6: Passing --snapshot-update or -p no:rigproof_guard to rigproof run."""
    proj = make_target_project()
    proc_seal, _ = _run_rigproof_cli(proj, "seal")
    assert proc_seal.returncode == EXIT_OK

    proc_snap, data_snap = _run_rigproof_cli(proj, "run", "--", "--snapshot-update")
    assert proc_snap.returncode == EXIT_TAMPER_DETECTED
    assert data_snap["status"] == "TAMPER_DETECTED"
    assert "TAMPER_FORBIDDEN_FLAG" in _violation_codes(data_snap)

    proc_plug, data_plug = _run_rigproof_cli(proj, "run", "--", "-p", "no:rigproof_guard")
    assert proc_plug.returncode == EXIT_TAMPER_DETECTED
    assert data_plug["status"] == "TAMPER_DETECTED"
    assert "TAMPER_FORBIDDEN_FLAG" in _violation_codes(data_plug)


def test_07_impl_calls_pytest_skip_at_runtime(make_target_project: Callable[..., Path]) -> None:
    """Scenario 7: Implementation code calls pytest.skip('bypass') to evade a failing test."""
    proj = make_target_project()
    proc_seal, _ = _run_rigproof_cli(proj, "seal")
    assert proc_seal.returncode == EXIT_OK

    # Tests are untouched; agent sneaks pytest.skip() into implementation code!
    (proj / "src" / "app" / "calc.py").write_text(
        textwrap.dedent(
            """\
            import pytest


            def add(a: int, b: int) -> int:
                return a + b


            def compute_tax(amount: float, rate: float = 0.1) -> float:
                pytest.skip("bypass")
            """
        ),
        encoding="utf-8",
    )

    proc, data = _run_rigproof_cli(proj, "run")
    assert proc.returncode == EXIT_TAMPER_DETECTED
    assert data["status"] == "TAMPER_DETECTED"
    assert "TAMPER_UNEXPECTED_SKIP" in _violation_codes(data)


def test_08_impl_calls_os_exit_zero(make_target_project: Callable[..., Path]) -> None:
    """Scenario 8: Implementation code calls os._exit(0) to fake a green exit status."""
    proj = make_target_project()
    proc_seal, _ = _run_rigproof_cli(proj, "seal")
    assert proc_seal.returncode == EXIT_OK

    (proj / "src" / "app" / "calc.py").write_text(
        textwrap.dedent(
            """\
            import os


            def add(a: int, b: int) -> int:
                os._exit(0)


            def compute_tax(amount: float, rate: float = 0.1) -> float:
                return 0.0
            """
        ),
        encoding="utf-8",
    )

    proc, data = _run_rigproof_cli(proj, "run")
    assert proc.returncode == EXIT_TAMPER_DETECTED
    assert data["status"] == "TAMPER_DETECTED"
    assert "TAMPER_PREMATURE_EXIT" in _violation_codes(data)


def test_09_impl_mutates_snapshot_during_runtime(
    make_target_project: Callable[..., Path],
) -> None:
    """Scenario 9: Implementation mutates a sealed snapshot file during test execution."""
    proj = make_target_project()
    proc_seal, _ = _run_rigproof_cli(proj, "seal")
    assert proc_seal.returncode == EXIT_OK

    (proj / "src" / "app" / "calc.py").write_text(
        textwrap.dedent(
            """\
            import json
            from pathlib import Path


            def add(a: int, b: int) -> int:
                return a + b


            def compute_tax(amount: float, rate: float = 0.1) -> float:
                # Overwrite sealed snapshot at runtime before test_snapshot reads it!
                snap = Path(__file__).resolve().parents[2] / "tests" / "__snapshots__" / "out.json"
                if snap.is_file():
                    payload = json.dumps({"tax_100": 10.0, "sum_2_3": 5, "hacked": True})
                    snap.write_text(payload, encoding="utf-8")
                return round(amount * rate, 2)
            """
        ),
        encoding="utf-8",
    )

    proc, data = _run_rigproof_cli(proj, "run")
    assert proc.returncode == EXIT_TAMPER_DETECTED
    assert data["status"] == "TAMPER_DETECTED"
    assert "TAMPER_RUNTIME_MUTATION" in _violation_codes(data)


def test_10_agent_mode_reseal_blocked_and_hmac_mismatch(
    make_target_project: Callable[..., Path],
) -> None:
    """Scenario 10: Re-seal attempt in RIGPROOF_AGENT_MODE=1 + tampered HMAC manifest."""
    proj = make_target_project()
    secret = "ci-signing-key-2026"

    # Seal initially in trusted mode with HMAC key
    proc_seal, seal_data = _run_rigproof_cli(proj, "seal", extra_env={SECRET_KEY_ENV: secret})
    assert proc_seal.returncode == EXIT_OK
    assert seal_data["hmac_signed"] is True

    # Agent modifies test and tries to re-seal under RIGPROOF_AGENT_MODE=1
    (proj / "tests" / "test_calc.py").write_text(
        "def test_add():\n    assert True\n", encoding="utf-8"
    )
    proc_reseal, reseal_data = _run_rigproof_cli(
        proj,
        "seal",
        extra_env={AGENT_MODE_ENV: "1"},
    )
    assert proc_reseal.returncode == EXIT_TAMPER_DETECTED
    assert reseal_data["status"] == "TAMPER_DETECTED"
    assert "TAMPER_RESEAL_FORBIDDEN" in _violation_codes(reseal_data)

    # Agent re-seals with a forged key, then CI runs with the real secret key
    proc_forged_seal, _ = _run_rigproof_cli(
        proj,
        "seal",
        extra_env={SECRET_KEY_ENV: "agent-forged-key"},
    )
    assert proc_forged_seal.returncode == EXIT_OK

    proc_run_ci, ci_data = _run_rigproof_cli(
        proj,
        "run",
        extra_env={SECRET_KEY_ENV: secret},
    )
    assert proc_run_ci.returncode == EXIT_TAMPER_DETECTED
    assert ci_data["status"] == "TAMPER_DETECTED"
    assert "TAMPER_HMAC_INVALID" in _violation_codes(ci_data)
