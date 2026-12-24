# @rigproof/vitest

**TypeScript / `Vitest` implementation of [RigProof Core Spec v1](../../spec/v1.md) and the [Vitest Runner Profile](../../spec/profiles/vitest.md).**

`@rigproof/vitest` wraps `vitest` with **zero runtime dependencies** (Node.js built-ins only: `node:crypto`, `node:fs`, `node:path`) to cryptographically prove your sealed test suite executed to completion without AI coding agent reward hacking.

## Features (`v0.1.0`)

- **Strict Exit Code Contract**: `0` pass, `1` contract failure, `2` usage error, `10` `TAMPER_DETECTED`
- **6 CLI Subcommands (`rigproof` / `rigproof-vitest`)**: `init`, `seal`, `verify`, `run`, `ast-check`, `audit`
- **Manifest Sealing & HMAC-SHA256 Signing**: Cross-language canonical JSON (`spec/fixtures/` compatible), SHA-256 file sealing, `vitest list --json` expected nodeid collection, and `RIGPROOF_SECRET_KEY` / `--key-file` HMAC verification
- **Re-Seal Lock**: Blocks re-sealing under `RIGPROOF_AGENT_MODE=1`, external manifests, and read-only (`chmod 444`) manifests (`TAMPER_RESEAL_FORBIDDEN`)
- **Pre-Run & Post-Run Verification**: Detects 1-byte test/snapshot edits (`TAMPER_FILE_MODIFIED`), runtime mutations (`TAMPER_RUNTIME_MUTATION`), and untracked `vitest.config.*` / `vite.config.*` / `vitest.setup.*` hooks (`TAMPER_UNTRACKED_HOOK`)
- **CLI Flag & Environment Sanitizer**: Blocks `-u`/`--updateSnapshot`, `-t`/`--testNamePattern`, `--exclude`, `--shard`, `--only`, `-c`/`--config`, `--reporter`, `--setupFiles`, and `NODE_OPTIONS`, `NODE_PATH`, `VITEST_CONFIG`, `VITE_CONFIG`
- **Isolated Runner & Nonce Completion Receipt**: Custom Vitest reporter (`@rigproof/vitest/reporter`) signs an HMAC-SHA256 completion receipt with a per-run 32-byte nonce, catching `process.exit(0)` (`TAMPER_PREMATURE_EXIT`), runtime `ctx.skip()` (`TAMPER_UNEXPECTED_SKIP`), and dropped tests via `it.only` (`TAMPER_MISSING_TESTS`)
- **7-Pattern Static Guard (`ast-check`)**: Detects `.skip`/`.only`/`.todo`, `ctx.skip()`, tautological assertions, empty test bodies, swallowed assertions, `process.exit()`/`process.abort()`, and runner monkey-patching
- **Hash-Chained Audit Log**: Conflict-free `.rigproof/events/*.jsonl` audit trail with direct `.git/HEAD` fallback and bounded 3-element diagnostics (`contract`, `diff`, `recovery_action`)

## Quickstart

```bash
# Install in a Vitest project (Node >= 22, Vitest >= 2)
npm install --save-dev @rigproof/vitest

# 1. Initialize .rigproof/ directory
npx rigproof init

# 2. Seal tests, snapshots, configs, and expected nodeids (trusted environment)
RIGPROOF_SECRET_KEY="your-ci-secret" npx rigproof seal --strict-ast

# 3. Fast integrity check (no test execution)
RIGPROOF_SECRET_KEY="your-ci-secret" npx rigproof verify

# 4. Run sealed tests (agent-friendly JSON output)
RIGPROOF_AGENT_MODE=1 RIGPROOF_SECRET_KEY="your-ci-secret" npx rigproof run --json

# 5. Fast debug iteration on a single failing test (partial_run=true, not certified)
npx rigproof run --focus tests/calc.test.ts --json

# 6. PR review audit summary
npx rigproof audit --last 20
```

## Configuration

Configure via the `"rigproof"` key in `package.json` or a `rigproof.config.json` file at the project root:

```json
{
  "extra_protected_patterns": ["tests/fixtures/**"],
  "exclude_patterns": [".git/**", "node_modules/**", ".rigproof/**", "dist/**"],
  "manifest_path": ".rigproof/manifest.json",
  "events_dir": ".rigproof/events",
  "max_chars": 4000,
  "strict_ast": false
}
```

## Development & Verification

```bash
cd packages/vitest
npm install
npm run typecheck
npm run build
npm test
```

`npm test` runs unit tests, `spec/fixtures/` cross-language golden vector conformance tests, and all 10 unmocked red-team E2E scenarios against the real `vitest` binary (`tests/adversarial_cheating.test.ts`).

## Hardening Against GUI Coding Agents

1. Immediately after sealing: `chmod 444 .rigproof/manifest.json`
2. Sign and verify with `RIGPROOF_SECRET_KEY` (or `--key-file`) in CI
3. Review `rigproof audit --last 20` for `Seals`, `Tamper attempts: 0`, and `Last run certified full pass: YES`
