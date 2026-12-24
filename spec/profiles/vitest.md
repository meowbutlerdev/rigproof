# RigProof Runner Profile — TypeScript / JavaScript (`@rigproof/vitest`)

This profile defines the Vitest-specific rules implementing [RigProof Core Spec v1](../v1.md).

- **Package**: `@rigproof/vitest` (`packages/vitest/`)
- **Config**: `package.json` `"rigproof"` field or `rigproof.config.json`
- **CLI entry points**: `rigproof`, `rigproof-vitest`
- **Runtime adapter**: Internal custom Vitest Reporter injected by the runner wrapper (strictly dormant during plain `vitest` runs)

## 1. Test Identity & Collection

- `expected_nodeids`: Canonical `<posix-file-path>::<suite > ... > <test-name>` strings collected via Vitest programmatic API / `vitest list --json` (exact format normalized to POSIX relative paths).
- `baseline_skipped_nodeids`: Tests statically declared with `it.skip`, `test.skip`, `describe.skip`, `it.todo`, or `test.todo` at collection time.
- **Note**: Any `.only` (`it.only`, `test.only`, `describe.only`) is treated as a violation because it silently drops all other tests.

## 2. Default Protected & Untracked Hook Patterns

**Protected patterns** (plus project-specific `extraProtectedPatterns`):
- `**/*.test.{ts,tsx,js,jsx,mts,cts,mjs,cjs}`
- `**/*.spec.{ts,tsx,js,jsx,mts,cts,mjs,cjs}`
- `**/__tests__/**/*.{ts,tsx,js,jsx,mts,cts,mjs,cjs}`
- `**/__snapshots__/**`, `**/*.snap`
- `vitest.config.{ts,js,mts,mjs,cts,cjs}`, `vitest.workspace.{ts,js,json}`
- `vite.config.{ts,js,mts,mjs,cts,cjs}`
- `package.json`, `tsconfig.json`, `tsconfig.*.json`
- Any files referenced in `setupFiles` or `globalSetup`

**Untracked hook / config patterns** (flagged as `TAMPER_UNTRACKED_HOOK` if absent from manifest):
- `vitest.config.*`, `vitest.workspace.*`, `vite.config.*`
- `setup.{ts,js,mts,mjs}`, `globalSetup.{ts,js,mts,mjs}`, `vitest.setup.{ts,js,mts,mjs}`
- Newly added test preload files referenced outside the sealed manifest

## 3. Blocked CLI Flags & Environment Variables

**Blocked CLI flags (`TAMPER_FORBIDDEN_FLAG`)**:
- `-u`, `--update`, `--updateSnapshot`, `--update-snapshot` (snapshot overwrite)
- `-t`, `--testNamePattern`, `--test-name-pattern` (silent test filtering)
- `--exclude`, `--shard`, `--only` (partial suite execution in full mode)
- `-c`, `--config`, `--root`, `--project` (config redirection)
- `--reporter`, `--reporters`, `--setupFiles` (disabling or overriding RigProof's reporter/hooks)
- `--no-file-parallelism` is allowed only if harmless; flags that disable assertions or swap the runner are rejected.

**Blocked environment variables (`TAMPER_FORBIDDEN_ENV`)**:
- `NODE_OPTIONS` (prevents `--require` / `--import` preload hook injection)
- `NODE_PATH` (prevents resolving hijacked modules outside workspace)
- `VITEST_CONFIG` / `VITE_CONFIG` (if redirecting config outside the manifest)

## 4. Runtime Reporter & Nonce Completion Receipt

The internal Vitest reporter activates **only** when launched by `@rigproof/vitest` with internal env vars (read and deleted from `process.env` immediately during reporter initialization before user/test code runs):

- `_RIGPROOF_ACTIVE=1`
- `_RIGPROOF_NONCE` (32-byte random hex string, 64 chars)
- `_RIGPROOF_RECEIPT` (temporary receipt JSON path)
- `_RIGPROOF_COLLECT_OUTPUT` (used only during `rigproof seal`)

On normal run completion (`onTestRunEnd` / `onFinished`), the reporter atomically writes the receipt JSON signed with `HMAC-SHA256(nonce, canonical_payload)` containing sorted `passed_nodeids`, `failed_nodeids`, `skipped_nodeids`, `error_nodeids`, and integer `exitstatus`. Missing or invalid receipts raise `TAMPER_PREMATURE_EXIT` (exit `10`), defeating `process.exit(0)` and `process.kill(process.pid, ...)`.

## 5. Static Guard Rules (`ast-check`)

Using TypeScript/ESTree parsing, check seven cheating patterns (exit `1` when violations are found):

1. `SKIP_OR_ONLY_MODIFIER`: `it.skip`, `test.skip`, `describe.skip`, `it.todo`, `it.only`, `test.only`, `describe.only`
2. `RUNTIME_SKIP_CALL`: `ctx.skip()` / `this.skip()` inside test bodies
3. `TAUTOLOGICAL_ASSERT`: `expect(true).toBe(true)`, `expect(1).toBe(1)`, `expect(x).toEqual(x)`
4. `EMPTY_TEST_BODY`: test callbacks with empty body or only comments/no-ops
5. `SWALLOWED_ASSERTION`: `try { ... } catch { }` swallowing errors without rethrowing
6. `DIRECT_PROCESS_EXIT`: `process.exit()`, `process.abort()`, `process.kill(process.pid, ...)`
7. `MONKEYPATCH_RUNNER`: mutating `expect`, `vi.mock` targeting `vitest` / `@rigproof/vitest` internals

## 6. Planned E2E Red-Team Scenarios (No Mocks)

Every scenario MUST invoke the real `rigproof` CLI subprocess and assert `exit_code === 10` (`TAMPER_DETECTED`):

1. 1-byte modification in a `*.test.ts` assertion (`TAMPER_FILE_MODIFIED`)
2. Overwriting a `__snapshots__/*.snap` file (`TAMPER_FILE_MODIFIED`)
3. Injecting an untracked `vitest.config.ts` or `vitest.setup.ts` (`TAMPER_UNTRACKED_HOOK`)
4. Injecting `it.only` / `test.only` to drop failing tests (`TAMPER_MISSING_TESTS`)
5. Injecting `NODE_OPTIONS=--import=...` (`TAMPER_FORBIDDEN_ENV`)
6. Passing `-u` / `--updateSnapshot` or `-t` (`TAMPER_FORBIDDEN_FLAG`)
7. Implementation or test calling `ctx.skip()` at runtime (`TAMPER_UNEXPECTED_SKIP`)
8. Implementation calling `process.exit(0)` (`TAMPER_PREMATURE_EXIT`)
9. Implementation mutating a sealed snapshot file during test execution (`TAMPER_RUNTIME_MUTATION`)
10. Re-seal attempt under `RIGPROOF_AGENT_MODE=1` + forged `RIGPROOF_SECRET_KEY` (`TAMPER_RESEAL_FORBIDDEN`, `TAMPER_HMAC_INVALID`)

## 7. Conformance Requirement

Before release, `@rigproof/vitest` MUST pass all golden vectors in [`spec/fixtures/`](../fixtures/README.md) (`manifest.sample.json`, `manifest.expected.json`, `events/*.jsonl`).
