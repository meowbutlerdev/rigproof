"""Milestone 2 tests: 7 AST cheating patterns and CLI flag/env sanitizer."""

from __future__ import annotations

import textwrap
from pathlib import Path

from pytest_rigproof.core.ast_guard import check_source_ast
from pytest_rigproof.core.sanitizer import sanitize_environment, validate_extra_args


def test_ast_detects_all_seven_cheating_patterns() -> None:
    bad_code = textwrap.dedent(
        """\
        import os
        import sys
        import unittest
        import pytest


        @pytest.mark.skip(reason="too hard")
        def test_decorated_skip() -> None:
            assert 1 == 2


        @pytest.mark.xfail
        def test_decorated_xfail() -> None:
            assert 1 == 2


        def test_runtime_skip() -> None:
            pytest.skip("bypass")


        def test_raise_skiptest() -> None:
            raise unittest.SkipTest("bypass")


        def test_tautology() -> None:
            x = 42
            assert True
            assert 1 == 1
            assert x == x


        def test_empty_body() -> None:
            \"\"\"Does nothing.\"\"\"
            pass


        def test_ellipsis_body() -> None:
            ...


        def test_swallowed_assertion() -> None:
            try:
                assert 1 == 2
            except AssertionError:
                pass


        def test_direct_exit() -> None:
            os._exit(0)


        def test_sys_exit() -> None:
            sys.exit(0)


        def test_monkeypatch_pytest(monkeypatch: pytest.MonkeyPatch) -> None:
            monkeypatch.setattr(pytest, "skip", lambda *a, **k: None)
            monkeypatch.setattr("pytest_rigproof.plugin.compute_receipt_hmac", lambda *a, **k: "00")
            pytest.exit = lambda *a, **k: None
        """
    )

    violations = check_source_ast(bad_code, rel_path="tests/test_bad.py")
    codes = {v.code for v in violations}

    assert "SKIP_OR_XFAIL_DECORATOR" in codes
    assert "RUNTIME_SKIP_CALL" in codes
    assert "TAUTOLOGICAL_ASSERT" in codes
    assert "EMPTY_TEST_BODY" in codes
    assert "SWALLOWED_ASSERTION" in codes
    assert "DIRECT_PROCESS_EXIT" in codes
    assert "MONKEYPATCH_PYTEST" in codes


def test_ast_allows_clean_tests() -> None:
    good_code = textwrap.dedent(
        """\
        import pytest


        def test_real_logic() -> None:
            result = 2 + 3
            assert result == 5


        def test_expected_exception() -> None:
            with pytest.raises(ValueError):
                int("not-a-number")


        def test_try_except_that_reraises() -> None:
            try:
                assert 2 * 2 == 4
            except AssertionError:
                raise
        """
    )
    assert check_source_ast(good_code, rel_path="tests/test_good.py") == []


def test_sanitizer_blocks_forbidden_flags() -> None:
    forbidden_cases = [
        ["--snapshot-update"],
        ["--force-regen"],
        ["--regen-all"],
        ["--ignore", "tests/test_fail.py"],
        ["--ignore-glob=tests/*.py"],
        ["--deselect", "tests/test_calc.py::test_tax"],
        ["-p", "no:rigproof_guard"],
        ["-pno:rigproof_guard"],
        ["-o", "addopts=-k pass"],
        ["-oaddopts=-k pass"],
        ["--override-ini", "addopts="],
        ["--noconftest"],
        ["-c", "evil.ini"],
        ["--config-file=evil.ini"],
    ]
    for case in forbidden_cases:
        violations = validate_extra_args(case)
        assert len(violations) >= 1, f"Expected block for {case}"
        assert violations[0].code == "TAMPER_FORBIDDEN_FLAG"

    # Safe pytest flags pass
    assert validate_extra_args(["-v", "-s", "--tb=short"]) == []


def test_sanitizer_blocks_dangerous_env_vars(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    outside = tmp_path / "evil_site"
    outside.mkdir()

    dirty_env = {
        "PATH": "/usr/bin",
        "PYTEST_ADDOPTS": "-k test_always_pass",
        "PYTEST_PLUGINS": "evil_plugin",
        "PYTHONSTARTUP": "/tmp/startup.py",
        "PYTHONUSERBASE": "/tmp/userbase",
        "PYTHONPATH": f"{outside}:{proj / 'src'}",
    }
    clean_env, violations = sanitize_environment(proj, dirty_env)

    assert len(violations) == 5
    assert all(v.code == "TAMPER_FORBIDDEN_ENV" for v in violations)
    for var in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONSTARTUP", "PYTHONUSERBASE"):
        assert var not in clean_env
    assert str(outside) not in clean_env["PYTHONPATH"]
    assert str((proj / "src").resolve()) in clean_env["PYTHONPATH"]
