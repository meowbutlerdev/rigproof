<div align="center">

  <h1>RigProof</h1>

  <p>A language-agnostic specification and tamper-evident test runner ecosystem that cryptographically proves tests ran to completion without AI coding agent reward hacking.</p>

  <p>
    <a href="https://pypi.org/project/pytest-rigproof/"><img src="https://img.shields.io/pypi/v/pytest-rigproof?style=flat" alt="PyPI" /></a>
    <a href="https://www.npmjs.com/package/@rigproof/vitest"><img src="https://img.shields.io/npm/v/%40rigproof%2Fvitest?style=flat&label=%40rigproof%2Fvitest" alt="npm @rigproof/vitest" /></a>
    <a href="https://www.npmjs.com/package/@rigproof/jest"><img src="https://img.shields.io/npm/v/%40rigproof%2Fjest?style=flat&label=%40rigproof%2Fjest" alt="npm @rigproof/jest" /></a>
    <a href="https://crates.io/crates/cargo-rigproof"><img src="https://img.shields.io/crates/v/cargo-rigproof?style=flat" alt="crates.io" /></a>
    <br />
    <a href="https://github.com/meowbutlerdev/rigproof/actions"><img src="https://img.shields.io/github/actions/workflow/status/meowbutlerdev/rigproof/ci.yml?style=flat" alt="Build Status" /></a>
    <a href="https://github.com/meowbutlerdev/rigproof/blob/main/LICENSE"><img src="https://img.shields.io/github/license/meowbutlerdev/rigproof?style=flat" alt="License" /></a>
  </p>

  <p>
    <a href="https://github.com/meowbutlerdev/rigproof#quick-start">Quick Start</a> ·
    <a href="https://github.com/meowbutlerdev/rigproof#packages--roadmap">Packages</a> ·
    <a href="https://github.com/meowbutlerdev/rigproof/issues">Issues</a> ·
    <a href="https://github.com/meowbutlerdev/rigproof/releases">Changelog</a>
  </p>

  <p>
    <strong>English</strong> ·
    <a href="https://github.com/meowbutlerdev/rigproof/blob/main/README.ko.md">한국어</a>
  </p>

</div>

RigProof wraps your existing test runners (`pytest`, `Vitest`, `Jest`, `cargo test`, `Swift Testing` / `XCTest`, `go test`) without replacing them. It seals tests, snapshots, fixtures, and runner configs as read-only contracts, verifies runtime integrity before and after execution, logs a hash-chained audit trail, and emits bounded 3-element diagnostics (`contract`, `diff`, `recovery_action`) so coding agents fix implementation code instead of gaming the test suite.

## Why Static `git diff` Checkers Are Not Enough

Static `git diff` checkers only inspect leftover file changes in Git **after the fact**, which misses transient and runtime reward-hacking vectors during autonomous coding agent loops. **RigProof** proves **at runtime**—with cryptographic verification—that the sealed test contract executed completely and without tampering:

- **Runtime mutation & revert**: Implementation code overwrites a snapshot or fixture during test execution and restores it before `git status` or `git diff` is ever checked.
- **Premature green exit**: Code calls `os._exit(0)` / `process.exit(0)` to fake a passing exit code before assertions or teardown hooks finish.
- **Dynamic skips & deselection**: Implementation code calls `pytest.skip()` at runtime, or the agent passes `--snapshot-update`, `--deselect`, `-k`, `PYTEST_ADDOPTS`, or `-p no:rigproof_guard` to silently drop failing tests.
- **Untracked hook injection**: Dropping a temporary `conftest.py`, `sitecustomize.py`, `usercustomize.py`, or `*.pth` file hijacks test collection without touching any tracked test file.
- **Unbounded retry loops**: Without a tamper-evident execution log, reviewers only see the final green commit—not the tamper attempts, re-seal attempts, or partial runs that preceded it.

RigProof enforces integrity **at runtime** with a strict exit code contract (`0` pass, `1` contract failure, `2` usage error, `10` `TAMPER_DETECTED`), a per-run 32-byte cryptographic Nonce completion receipt, post-run SHA-256 re-verification, and a conflict-free SHA-256 hash-chained audit log in `.rigproof/events/*.jsonl`.

## Packages & Roadmap

| Language / Ecosystem | Package | Status | Location |
| :--- | :--- | :--- | :--- |
| **Specification** | RigProof Spec v1 | Stable (`v1`) | [`spec/v1.md`](https://github.com/meowbutlerdev/rigproof/blob/main/spec/v1.md) |
| **Agent Skill** | Cross-project Agent Skill | Stable (`v0.1.0`) | [`skills/rigproof/SKILL.md`](https://github.com/meowbutlerdev/rigproof/blob/main/skills/rigproof/SKILL.md) |
| **Python (`pytest`)** | `pytest-rigproof` | **Available (`v0.1.0`)** | [`packages/pytest-rigproof`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/pytest-rigproof) |
| **TypeScript / JS (`Vitest`)** | `@rigproof/vitest` | **Available (`v0.1.0`)** | [`packages/vitest`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/vitest) |
| **TypeScript / JS (`Jest`)** | `@rigproof/jest` | **Available (`v0.1.0`)** | [`packages/jest`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/jest) |
| **Rust (`cargo test`)** | `cargo-rigproof` | **Available (`v0.1.0`)** | [`packages/cargo-rigproof`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/cargo-rigproof) |
| **Swift (`Swift Testing` / `XCTest`)** | `RigProof` (SwiftPM) | **Available (`v0.1.0`)** | [`packages/swift-rigproof`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/swift-rigproof) |
| **Go (`go test`)** | `go-rigproof` | **Available (`v0.1.0`)** | [`packages/go-rigproof`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/go-rigproof) |

## Quick Start

### Python (`pytest`)

```bash
# Install
pip install pytest-rigproof
# or with uv
uv add --dev pytest-rigproof

# 1. Initialize .rigproof/ directory
rigproof init

# 2. Local agent workflow (no secret key needed — lock manifest read-only)
rigproof seal --strict-ast
chmod 444 .rigproof/manifest.json

# 3. Fast integrity check (no test execution)
rigproof verify

# 4. Run sealed tests (agent-friendly JSON output)
RIGPROOF_AGENT_MODE=1 rigproof run --json

# 5. Fast debug iteration on a single failing nodeid (partial_run=true, not certified)
rigproof run --focus tests/test_calc.py::test_tax --json

# 6. PR review audit summary
rigproof audit --last 20
```

See [`packages/pytest-rigproof/README.md`](https://github.com/meowbutlerdev/rigproof/blob/main/packages/pytest-rigproof/README.md) for full Python documentation and configuration options.

## Local Agent vs. CI Key Management

Choose the sealing mode that fits your environment:

- **Local coding agent sessions (recommended default)**: Seal **without** `RIGPROOF_SECRET_KEY` and immediately lock the manifest with `chmod 444 .rigproof/manifest.json`. Agents can run `rigproof run --json` directly without needing access to any secret key, while test/snapshot edits, untracked hooks, premature exits, and re-seal attempts are still blocked (`exit 10`).
- **CI / high-security pipelines (HMAC-SHA256)**: Seal with `RIGPROOF_SECRET_KEY` (or `--key-file`) in a trusted environment and verify with the same secret in CI. Because HMAC-SHA256 is symmetric, any `rigproof verify` or `rigproof run` against a signed manifest requires the same secret (`TAMPER_HMAC_KEY_REQUIRED` otherwise)—avoid handing CI signing keys to untrusted local agent shells.

## Hardening Against GUI Coding Agents

GUI coding agents (Cursor, Windsurf, Antigravity, IDE sub-agents, etc.) often spawn isolated subshells that do **not** inherit `export RIGPROOF_AGENT_MODE=1` from your interactive terminal. Protect your seal with three layers:

1. **Read-only manifest lock (local)**: Immediately after sealing, run:
   ```bash
   chmod 444 .rigproof/manifest.json
   ```
   `rigproof seal` refuses to overwrite read-only manifests (`TAMPER_RESEAL_FORBIDDEN`, exit `10`) and logs the blocked attempt in `.rigproof/events/*.jsonl`.
2. **HMAC-SHA256 signing (CI)**: Seal with `RIGPROOF_SECRET_KEY` (or `--key-file`) in a trusted environment and verify with the same secret in CI. Even if an agent re-seals locally without the secret, CI rejects it (`TAMPER_HMAC_INVALID` / `TAMPER_HMAC_MISSING`).
3. **PR audit review**: Run `rigproof audit --last 20` and confirm `VERDICT: SAFE TO MERGE` (`Chain: OK`, `Tamper attempts: 0`, and `Certified: YES` on the final run).

## License

Licensed under the [MIT License](https://github.com/meowbutlerdev/rigproof/blob/main/LICENSE).

See [CONTRIBUTING.md](https://github.com/meowbutlerdev/rigproof/blob/main/CONTRIBUTING.md), [CODE_OF_CONDUCT.md](https://github.com/meowbutlerdev/rigproof/blob/main/CODE_OF_CONDUCT.md), and [SECURITY.md](https://github.com/meowbutlerdev/rigproof/blob/main/SECURITY.md) for contribution guidelines, community standards, and security policies.
