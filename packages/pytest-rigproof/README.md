# pytest-rigproof

**Python / `pytest` implementation of the [RigProof v1 specification](../../spec/v1.md): tamper-evident sealed test runner, hash-chained audit log, and bounded self-recovery diagnostics for AI coding agents.**

`pytest-rigproof` wraps your existing `pytest` ecosystem (`Syrupy`, `pytest-regressions`, `Schemathesis`, `Pandera`, etc.) without replacing it. It structurally blocks reward hacking—such as silently modifying test assertions or snapshots, injecting `conftest.py` / `sitecustomize.py` hooks, passing `--snapshot-update` or `PYTEST_ADDOPTS`, calling `pytest.skip()` from implementation code, or faking green runs via `os._exit(0)`.

## Features

- **5-Layer Tamper-Evident Defense**
  1. **Contract Seal & Optional HMAC-SHA256**: Seals test files, `conftest.py`, snapshots (`__snapshots__/**`, `*.ambr`, `tests/**/*.json|yaml|yml`), and config files with SHA-256 digests, expected `pytest --collect-only` nodeids, baseline skips, and optional `RIGPROOF_SECRET_KEY` / `--key-file` HMAC signing. Blocks re-sealing under `RIGPROOF_AGENT_MODE=1` or external/read-only manifests.
  2. **Untracked Hook Detection**: Immediately blocks newly added `conftest.py`, `sitecustomize.py`, `usercustomize.py`, or `*.pth` files anywhere in the workspace.
  3. **CLI Flag & Env Sanitization**: Blocks bypass flags (`--snapshot-update`, `--force-regen`, `--regen-all`, `--ignore`, `--deselect`, `-p no:rigproof_guard`, `-o addopts=...`, `--override-ini`, `--noconftest`, `-c`) and dangerous env vars (`PYTEST_ADDOPTS`, `PYTEST_PLUGINS`, `PYTHONSTARTUP`, `PYTHONUSERBASE`, external `PYTHONPATH`).
  4. **Runtime Nonce Proof & Post-Run Re-Verification**: Issues a per-run 32-byte cryptographic nonce to the internal `rigproof_guard` plugin; `pytest_sessionfinish` signs a completion receipt with `HMAC-SHA256`, defeating `os._exit(0)` / `sys.exit(0)`, missing nodeids, unexpected runtime `pytest.skip()`, and runtime mutation of sealed files (`TAMPER_RUNTIME_MUTATION`).
  5. **AST Static Guard & Conflict-Free Audit Trail**: Scans tests for 7 static cheating patterns (`ast-check`) and logs every `run`, `verify`, and `seal` event (both allowed and blocked) to `.rigproof/events/<YYYYMMDDTHHMMSS>_<uuid>.jsonl` with SHA-256 hash chaining (`audit` shows `P/F/E/S`, `Seals`, `Tamper attempts`, and Git commit even in restricted sandboxes via direct `.git/HEAD` resolution).
- **Bounded 3-Element Agent Diagnostics**: Compresses failures into `contract`, `diff`, and `recovery_action` within `--max-chars` (default `4000`).
- **Zero Impact on Plain `pytest`**: The `rigproof_guard` plugin remains completely dormant during normal `pytest` invocations.

## Installation

```bash
pip install pytest-rigproof
# or with uv
uv add --dev pytest-rigproof
```

Both `rigproof` and `pytest-rigproof` CLI commands are registered.

## Quickstart

```bash
# 1. Initialize .rigproof/ directory
uv run rigproof init

# 2. Seal tests, snapshots, configs, and expected nodeids (trusted environment)
RIGPROOF_SECRET_KEY="your-ci-secret" uv run rigproof seal --strict-ast

# 3. Fast integrity check (no pytest execution)
RIGPROOF_SECRET_KEY="your-ci-secret" uv run rigproof verify

# 4. Run sealed tests (agent-friendly JSON output)
RIGPROOF_AGENT_MODE=1 RIGPROOF_SECRET_KEY="your-ci-secret" uv run rigproof run --json

# 5. Fast debug iteration on a single failing nodeid (partial_run=true, not certified)
uv run rigproof run --focus tests/test_calc.py::test_tax --json

# 6. Static AST audit for cheating patterns
uv run rigproof ast-check

# 7. PR review audit summary
uv run rigproof audit --last 20
```

## Hardening Against GUI Coding Agents

GUI coding agents (Cursor, Windsurf, Antigravity, IDE sub-agents, etc.) often spawn isolated subshells that do **not** inherit `export RIGPROOF_AGENT_MODE=1` from your personal terminal. To prevent an agent from silently running `rigproof seal`:

1. **Read-only manifest lock (local)**: Immediately after sealing, run `chmod 444 .rigproof/manifest.json`. `rigproof seal` refuses to overwrite read-only manifests (`TAMPER_RESEAL_FORBIDDEN`, exit `10`) and records the blocked attempt in `audit`.
2. **HMAC-SHA256 signing (CI)**: Seal with `RIGPROOF_SECRET_KEY` (or `--key-file`) in a trusted environment and verify with the same secret in CI. Even if an agent re-seals locally without the secret, CI immediately rejects it (`TAMPER_HMAC_INVALID` / `TAMPER_HMAC_MISSING`).
3. **PR audit review**: Run `rigproof audit --last 20` and verify `Seals` count, `Tamper attempts: 0`, and `Last run certified full pass: YES`.

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Seal intact and tests passed (`certified_pass: true` on full `run`; `partial_run: true` on `--focus`), or `init`/`seal`/`verify`/`audit`/`ast-check` clean |
| `1` | Seal intact, but normal test/contract failure (or `ast-check` / `seal --strict-ast` findings) |
| `2` | Usage error (missing manifest, invalid key file, or collection error) |
| `10` | **`TAMPER_DETECTED`** (file modification/deletion, untracked hook, forbidden flag/env, `os._exit`, unexpected skip, missing tests, runtime mutation, HMAC failure, or forbidden re-seal) |

## Configuration (`pyproject.toml`)

```toml
[tool.rigproof]
extra_protected_patterns = ["fixtures/**/*.csv"]
manifest_path = ".rigproof/manifest.json"
events_dir = ".rigproof/events"
max_chars = 4000
strict_ast = false
```
