# @rigproof/jest

**TypeScript / `Jest` implementation of [RigProof Core Spec v1](../../spec/v1.md) and the [Jest Runner Profile](../../spec/profiles/jest.md).**

`@rigproof/jest` wraps `jest` with **zero runtime dependencies** (Node.js built-ins only: `node:crypto`, `node:fs`, `node:path`) to cryptographically prove your sealed test suite executed to completion without AI coding agent reward hacking.

## Features (`v0.1.0`)

- **Strict Exit Code Contract**: `0` pass, `1` contract failure, `2` usage error, `10` `TAMPER_DETECTED`
- **6 CLI Subcommands (`rigproof` / `rigproof-jest`)**: `init`, `seal`, `verify`, `run`, `ast-check`, `audit`
- **Manifest Sealing & HMAC-SHA256 Signing**: Cross-language canonical JSON (`spec/fixtures/` compatible), SHA-256 file sealing, non-executing Jest collection (`jest --json --testNamePattern=^$`), and `RIGPROOF_SECRET_KEY` / `--key-file` HMAC verification
- **Re-Seal Lock**: Blocks re-sealing under `RIGPROOF_AGENT_MODE=1`, external manifests, and read-only (`chmod 444`) manifests (`TAMPER_RESEAL_FORBIDDEN`)
- **Pre-Run & Post-Run Verification**: Detects 1-byte test/snapshot edits (`TAMPER_FILE_MODIFIED`), runtime mutations (`TAMPER_RUNTIME_MUTATION`), and untracked `jest.config.*` / `jest.setup.*` / `setupTests.*` / `babel.config.*` hooks (`TAMPER_UNTRACKED_HOOK`)
- **CLI Flag & Environment Sanitizer**: Blocks `-u`/`--updateSnapshot`, `-t`/`--testNamePattern`, `--testPathIgnorePatterns`, `--shard`, `-o`/`--onlyChanged`, `-c`/`--config`, `--reporters`, `--setupFiles*`, and `NODE_OPTIONS`, `NODE_PATH`, `JEST_CONFIG`
- **Isolated Runner & Nonce Completion Receipt**: Custom Jest reporter (`@rigproof/jest/reporter`) signs an HMAC-SHA256 completion receipt with a per-run 32-byte nonce, catching `process.exit(0)` (`TAMPER_PREMATURE_EXIT`), unexpected skips (`TAMPER_UNEXPECTED_SKIP`), and dropped tests via `it.only` (`TAMPER_MISSING_TESTS`)
- **7-Pattern Static Guard (`ast-check`)**: Detects `.skip`/`.only`/`.todo`/`xit`/`fit`, `pending()`, tautological assertions, empty test bodies, swallowed assertions, `process.exit()`/`process.abort()`, and `jest.mock` runner tampering
- **Hash-Chained Audit Log**: Conflict-free `.rigproof/events/*.jsonl` audit trail with direct `.git/HEAD` fallback and bounded 3-element diagnostics (`contract`, `diff`, `recovery_action`)

## Quickstart

```bash
# Install in a Jest project (Node >= 22, Jest >= 29)
npm install --save-dev @rigproof/jest

# 1. Initialize .rigproof/ directory
npx rigproof init

# 2. Seal tests, snapshots, configs, and expected nodeids (trusted environment)
RIGPROOF_SECRET_KEY="your-ci-secret" npx rigproof seal --strict-ast

# 3. Fast integrity check (no test execution)
RIGPROOF_SECRET_KEY="your-ci-secret" npx rigproof verify

# 4. Run sealed tests (agent-friendly JSON output)
RIGPROOF_AGENT_MODE=1 RIGPROOF_SECRET_KEY="your-ci-secret" npx rigproof run --json

# 5. Fast debug iteration on a single failing test file (partial_run=true, not certified)
npx rigproof run --focus tests/calc.test.js --json

# 6. PR review audit summary
npx rigproof audit --last 20
```

## Development & Verification

```bash
cd packages/jest
npm install
npm run typecheck
npm run build
npm test
```

`npm test` runs unit tests, `spec/fixtures/` cross-language golden vector conformance tests, and all 10 unmocked red-team E2E scenarios against the real `jest` binary (`tests/adversarial_cheating.test.ts`).

## Hardening Against GUI Coding Agents

1. Immediately after sealing: `chmod 444 .rigproof/manifest.json`
2. Sign and verify with `RIGPROOF_SECRET_KEY` (or `--key-file`) in CI
3. Review `rigproof audit --last 20` for `Seals`, `Tamper attempts: 0`, and `Last run certified full pass: YES`
