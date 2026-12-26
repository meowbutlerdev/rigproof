"""Milestone 4 tests: Typer CLI subcommands, --json mode, and exit code contracts."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from pytest_rigproof import (
    EXIT_CONTRACT_FAILURE,
    EXIT_OK,
    EXIT_TAMPER_DETECTED,
    EXIT_USAGE_ERROR,
)


def _run_cli(
    cwd: Path,
    *args: str,
    bin_name: str = "rigproof",
    env_override: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if env_override:
        env.update(env_override)
    return subprocess.run(
        [str(Path(sys.executable).parent / bin_name), *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_full_lifecycle_json(make_target_project: Callable[..., Path]) -> None:
    proj = make_target_project()

    # 1. init
    p_init = _run_cli(proj, "init", "--json")
    assert p_init.returncode == EXIT_OK
    assert json.loads(p_init.stdout)["ok"] is True

    # 2. verify before seal -> exit 2 (usage error: manifest missing)
    p_missing = _run_cli(proj, "verify", "--json")
    assert p_missing.returncode == EXIT_USAGE_ERROR

    # 3. seal
    p_seal = _run_cli(proj, "seal", "--json")
    assert p_seal.returncode == EXIT_OK
    seal_data = json.loads(p_seal.stdout)
    assert seal_data["ok"] is True
    assert seal_data["expected_test_count"] == 3

    # 4. verify (also test pytest-rigproof compatibility alias)
    p_verify = _run_cli(proj, "verify", "--json", bin_name="pytest-rigproof")
    assert p_verify.returncode == EXIT_OK
    assert json.loads(p_verify.stdout)["ok"] is True

    # 5. run (full)
    p_run = _run_cli(proj, "run", "--json")
    assert p_run.returncode == EXIT_OK
    run_data = json.loads(p_run.stdout)
    assert run_data["status"] == "PASSED"
    assert run_data["certified_pass"] is True

    # 6. ast-check (clean)
    p_ast = _run_cli(proj, "ast-check", "--json")
    assert p_ast.returncode == EXIT_OK
    assert json.loads(p_ast.stdout)["violation_count"] == 0

    # 7. audit
    p_audit = _run_cli(proj, "audit", "--last", "10", "--json")
    assert p_audit.returncode == EXIT_OK
    audit_data = json.loads(p_audit.stdout)
    assert audit_data["total_runs"] == 1
    assert audit_data["last_run_certified_pass"] is True
    assert audit_data["tamper_attempts"] == 0


def test_cli_seal_strict_ast_and_contract_failure(
    make_target_project: Callable[..., Path],
) -> None:
    proj = make_target_project(
        extra_files={
            "tests/test_bad_ast.py": "def test_empty() -> None:\n    pass\n",
        }
    )

    p_ast = _run_cli(proj, "ast-check", "--json")
    assert p_ast.returncode == EXIT_CONTRACT_FAILURE
    assert json.loads(p_ast.stdout)["violation_count"] >= 1

    p_seal_strict = _run_cli(proj, "seal", "--strict-ast", "--json")
    assert p_seal_strict.returncode == EXIT_CONTRACT_FAILURE

    # Remove bad test, seal, then break implementation -> exit 1
    (proj / "tests" / "test_bad_ast.py").unlink()
    assert _run_cli(proj, "seal").returncode == EXIT_OK

    (proj / "src" / "app" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return 0\n\n"
        "def compute_tax(amount: float, rate: float = 0.1) -> float:\n    return 0.0\n",
        encoding="utf-8",
    )
    p_fail = _run_cli(proj, "run", "--json")
    assert p_fail.returncode == EXIT_CONTRACT_FAILURE
    fail_data = json.loads(p_fail.stdout)
    assert fail_data["status"] == "FAILED"
    assert len(fail_data["diagnostics"]) >= 1

    # Tamper test -> exit 10
    (proj / "tests" / "test_calc.py").write_text(
        "def test_add():\n    assert True\n", encoding="utf-8"
    )
    p_tamper = _run_cli(proj, "run", "--json")
    assert p_tamper.returncode == EXIT_TAMPER_DETECTED
    assert json.loads(p_tamper.stdout)["status"] == "TAMPER_DETECTED"


def test_cli_init_preserves_toml_header_and_audit_shows_pfes(
    make_target_project: Callable[..., Path],
) -> None:
    proj = make_target_project()

    p_init = _run_cli(proj, "init")
    assert p_init.returncode == EXIT_OK
    assert "[tool.rigproof]" in p_init.stdout

    assert _run_cli(proj, "seal").returncode == EXIT_OK
    assert _run_cli(proj, "run").returncode == EXIT_OK

    p_audit = _run_cli(proj, "audit")
    assert p_audit.returncode == EXIT_OK
    assert "VERDICT: SAFE TO MERGE" in p_audit.stdout
    assert "3 pass" in p_audit.stdout
    assert "Seals: 1" in p_audit.stdout

    # Blocked seal under RIGPROOF_AGENT_MODE=1 is also recorded in audit telemetry
    p_blocked_seal = _run_cli(proj, "seal", "--json", env_override={"RIGPROOF_AGENT_MODE": "1"})
    assert p_blocked_seal.returncode == EXIT_TAMPER_DETECTED

    p_audit_json = _run_cli(proj, "audit", "--json")
    assert p_audit_json.returncode == EXIT_OK
    audit_data = json.loads(p_audit_json.stdout)
    assert audit_data["seal_events"] == 2
    assert audit_data["tamper_attempts"] == 1
    seal_statuses = [ev["status"] for ev in audit_data["events"] if ev["mode"] == "seal"]
    assert seal_statuses == ["PASSED", "TAMPER_DETECTED"]


def test_cli_audit_exits_tamper_on_corrupted_log_and_run_respects_config_max_chars(
    make_target_project: Callable[..., Path],
) -> None:
    proj = make_target_project()

    # Configure a tight max_chars in pyproject.toml
    pyproject = proj / "pyproject.toml"
    pyproject.write_text(
        pyproject.read_text(encoding="utf-8") + "\n[tool.rigproof]\nmax_chars = 40\n",
        encoding="utf-8",
    )

    assert _run_cli(proj, "seal").returncode == EXIT_OK

    # Break implementation to produce failure diagnostics and verify cfg.max_chars is applied
    (proj / "src" / "app" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return 0\n\n"
        "def compute_tax(amount: float, rate: float = 0.1) -> float:\n    return 0.0\n",
        encoding="utf-8",
    )
    p_fail_cfg = _run_cli(proj, "run", "--json")
    assert p_fail_cfg.returncode == EXIT_CONTRACT_FAILURE
    fail_cfg = json.loads(p_fail_cfg.stdout)

    p_fail_4000 = _run_cli(proj, "run", "--max-chars", "4000", "--json")
    assert p_fail_4000.returncode == EXIT_CONTRACT_FAILURE
    fail_4000 = json.loads(p_fail_4000.stdout)

    cfg_len = len(json.dumps(fail_cfg["diagnostics"], ensure_ascii=False))
    full_len = len(json.dumps(fail_4000["diagnostics"], ensure_ascii=False))
    assert cfg_len < full_len

    # Corrupt an event JSONL file and confirm `rigproof audit` exits EXIT_TAMPER_DETECTED (10)
    events_dir = proj / ".rigproof" / "events"
    event_file = sorted(events_dir.glob("*.jsonl"))[0]
    event_file.write_text('{"corrupted": true}\n', encoding="utf-8")

    p_audit_corrupt = _run_cli(proj, "audit", "--json")
    assert p_audit_corrupt.returncode == EXIT_TAMPER_DETECTED
    assert json.loads(p_audit_corrupt.stdout)["integrity_ok"] is False
