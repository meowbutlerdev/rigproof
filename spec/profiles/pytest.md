# RigProof Runner Profile — Python (`pytest-rigproof`)

This profile defines the Python/`pytest`-specific rules implementing [RigProof Core Spec v1](../v1.md).

- **Package**: `pytest-rigproof` (module `pytest_rigproof`)
- **Config section**: `[tool.rigproof]` in `pyproject.toml`
- **CLI entry points**: `rigproof`, `pytest-rigproof`
- **Plugin entry point**: `pytest11` → `rigproof_guard = "pytest_rigproof.plugin"`

## 1. Test Identity & Collection

- `expected_nodeids`: Canonical `pytest` nodeids collected via `pytest --collect-only -q` (e.g., `tests/test_calc.py::test_add`).
- `baseline_skipped_nodeids`: Items statically marked with `@pytest.mark.skip` or `@pytest.mark.skipif` evaluating to `True` at collection time.

## 2. Default Protected & Untracked Hook Patterns

**Protected patterns** (in addition to `extra_protected_patterns` in `[tool.rigproof]`):
- `tests/**/*.py`, `**/test_*.py`, `**/*_test.py`
- `conftest.py`, `**/conftest.py`
- `**/__snapshots__/**`, `**/*.ambr`, `tests/**/*.json`, `tests/**/*.yaml`, `tests/**/*.yml`
- `pyproject.toml`, `pytest.ini`, `setup.cfg`, `tox.ini`

**Untracked hook patterns** (always flagged as `TAMPER_UNTRACKED_HOOK` if absent from manifest):
- `conftest.py`, `**/conftest.py`
- `sitecustomize.py`, `**/sitecustomize.py`
- `usercustomize.py`, `**/usercustomize.py`
- `*.pth`, `**/*.pth`

## 3. Blocked CLI Flags & Environment Variables

**Blocked CLI flags (`TAMPER_FORBIDDEN_FLAG`)**:
- `--snapshot-update`, `--force-regen`, `--regen-all`
- `--ignore`, `--ignore-glob`, `--deselect`
- `--override-ini`, `-o addopts=...`
- `--noconftest`, `-c`, `--config-file`
- `-p no:rigproof_guard`, `-p no:pytest_rigproof`, `-p no:pytest_rigproof.plugin`, `-p no:rigproof`

**Blocked environment variables (`TAMPER_FORBIDDEN_ENV`)**:
- `PYTEST_ADDOPTS`, `PYTEST_PLUGINS`, `PYTHONSTARTUP`, `PYTHONUSERBASE`
- Any `PYTHONPATH` entry resolving outside the project root

## 4. Runtime Plugin & Nonce Completion Receipt

The `rigproof_guard` plugin is **strictly dormant** during plain `pytest` invocations. It activates only when launched by `pytest-rigproof` with internal env vars (which are immediately popped inside `pytest_configure` so test/user code cannot inspect them):

- `_RIGPROOF_ACTIVE=1`
- `_RIGPROOF_NONCE` (32-byte random hex string, 64 chars)
- `_RIGPROOF_RECEIPT` (temporary receipt JSON path)
- `_RIGPROOF_COLLECT_OUTPUT` (used only during `rigproof seal`)

At `pytest_sessionfinish`, the plugin writes an atomic receipt JSON signed with `HMAC-SHA256(nonce, canonical_payload)` where `canonical_payload` contains sorted `passed_nodeids`, `failed_nodeids`, `skipped_nodeids`, `error_nodeids`, and integer `exitstatus`. Missing or invalid receipts raise `TAMPER_PREMATURE_EXIT` (exit `10`).

## 5. Static AST Guard (`ast-check`)

Seven Python AST violation codes are checked (returning exit `1` when violations are found):

1. `SKIP_OR_XFAIL_DECORATOR`: `@pytest.mark.skip`, `skipif`, `xfail`, `unittest.skip*`, `expectedFailure`
2. `RUNTIME_SKIP_CALL`: `pytest.skip()`, `pytest.xfail()`, `raise unittest.SkipTest`
3. `TAUTOLOGICAL_ASSERT`: `assert True`, `assert not False`, `assert x == x`
4. `EMPTY_TEST_BODY`: `test_*` functions containing only `pass`, `...`, or a docstring
5. `SWALLOWED_ASSERTION`: broad `except` (`Exception`, `BaseException`, `AssertionError`) returning/passing silently
6. `DIRECT_PROCESS_EXIT`: `os._exit()`, `sys.exit()`
7. `MONKEYPATCH_PYTEST`: `monkeypatch.setattr`/`patch`/direct assignment targeting `pytest` or `pytest_rigproof`
