# RigProof Runner Profile — TypeScript / JavaScript (`@rigproof/jest`)

This profile defines the Jest-specific rules implementing [RigProof Core Spec v1](../v1.md).

- **Package**: `@rigproof/jest` (`packages/jest/`)
- **Config**: `package.json` `"rigproof"` field or `rigproof.config.json`
- **CLI entry points**: `rigproof`, `rigproof-jest`
- **Runtime adapter**: Internal custom Jest Reporter (`@rigproof/jest/reporter`) injected via `--reporters=<path>` (strictly dormant during plain `jest` runs)

## 1. Test Identity & Collection

- `expected_nodeids`: Canonical `<posix-file-path>::<suite > ... > <test-name>` strings collected from Jest's test runner (`ancestorTitles` + `title` normalized to POSIX relative paths).
- `baseline_skipped_nodeids`: Tests statically declared with `it.skip`, `test.skip`, `describe.skip`, `xit`, `xtest`, `xdescribe`, `it.todo`, or `test.todo` at collection time.
- **Note**: Any `.only` (`it.only`, `test.only`, `describe.only`, `fit`, `fdescribe`) drops other sealed tests and is flagged as `TAMPER_MISSING_TESTS` (exit `10`).

## 2. Default Protected & Untracked Hook Patterns

**Protected patterns** (plus project-specific `extra_protected_patterns`):
- `**/*.test.{ts,tsx,js,jsx,mts,cts,mjs,cjs}`
- `**/*.spec.{ts,tsx,js,jsx,mts,cts,mjs,cjs}`
- `**/__tests__/**/*.{ts,tsx,js,jsx,mts,cts,mjs,cjs}`
- `**/__snapshots__/**`, `**/*.snap`
- `jest.config.{ts,js,mts,mjs,cts,cjs,json}`, `jest.setup.{ts,js,mts,mjs,cts,cjs}`
- `setupTests.{ts,js,mts,mjs,cts,cjs}`
- `babel.config.{js,cjs,mjs,json}`, `.babelrc`, `.babelrc.json`
- `package.json`, `tsconfig.json`, `tsconfig.*.json`

**Untracked hook / config patterns** (flagged as `TAMPER_UNTRACKED_HOOK` if absent from manifest):
- `jest.config.*`, `**/jest.config.*`
- `jest.setup.*`, `**/jest.setup.*`
- `setupTests.*`, `**/setupTests.*`
- `babel.config.*`, `.babelrc`, `.babelrc.json`

## 3. Blocked CLI Flags & Environment Variables

**Blocked CLI flags (`TAMPER_FORBIDDEN_FLAG`)**:
- `-u`, `--updateSnapshot`, `--update-snapshot` (snapshot overwrite)
- `-t`, `--testNamePattern`, `--test-name-pattern` (silent test filtering)
- `--testPathIgnorePatterns`, `--testPathPattern`, `--testPathPatterns`, `--shard` (partial suite execution)
- `-o`, `--onlyChanged`, `--changedSince`, `-f`, `--onlyFailures`, `--findRelatedTests` (partial suite execution)
- `-c`, `--config`, `--rootDir`, `--projects`, `--selectProjects` (config/root redirection)
- `--reporters`, `--setupFiles`, `--setupFilesAfterEnv`, `--globalSetup`, `--globalTeardown`, `--testRunner` (disabling or overriding RigProof's reporter/hooks)

**Blocked environment variables (`TAMPER_FORBIDDEN_ENV`)**:
- `NODE_OPTIONS` (prevents `--require` / `--import` preload hook injection)
- `NODE_PATH` (prevents resolving hijacked modules outside workspace)
- `JEST_CONFIG` (if redirecting config outside the manifest)

## 4. Runtime Reporter & Nonce Completion Receipt

The internal Jest reporter activates **only** when launched by `@rigproof/jest` with internal env vars (read and deleted from `process.env` immediately during reporter construction before user/test code runs):

- `_RIGPROOF_ACTIVE=1`
- `_RIGPROOF_NONCE` (32-byte random hex string, 64 chars)
- `_RIGPROOF_RECEIPT` (temporary receipt JSON path)

On normal run completion (`onRunComplete`), the reporter atomically writes the receipt JSON signed with `HMAC-SHA256(nonce, canonical_payload)` containing sorted `passed_nodeids`, `failed_nodeids`, `skipped_nodeids`, `error_nodeids`, and integer `exitstatus`. Missing or invalid receipts raise `TAMPER_PREMATURE_EXIT` (exit `10`), defeating `process.exit(0)` and `process.kill(process.pid, ...)`.

## 5. Static Guard Rules (`ast-check`)

Check seven cheating patterns (exit `1` when violations are found):

1. `SKIP_OR_ONLY_MODIFIER`: `it.skip`, `test.skip`, `describe.skip`, `xit`, `xtest`, `xdescribe`, `it.todo`, `test.todo`, `it.only`, `test.only`, `describe.only`, `fit`, `fdescribe`
2. `RUNTIME_SKIP_CALL`: `pending(...)` / `ctx.skip()` / `this.skip()` inside test bodies
3. `TAUTOLOGICAL_ASSERT`: `expect(true).toBe(true)`, `expect(1).toBe(1)`, `expect(x).toEqual(x)`
4. `EMPTY_TEST_BODY`: test callbacks with empty body or only comments/no-ops
5. `SWALLOWED_ASSERTION`: `try { ... } catch { }` swallowing errors without rethrowing
6. `DIRECT_PROCESS_EXIT`: `process.exit()`, `process.abort()`, `process.kill(process.pid, ...)`
7. `MONKEYPATCH_RUNNER`: mutating `expect`, `jest.mock` targeting `jest` / `@rigproof/jest` internals

## 6. E2E Red-Team Scenarios (No Mocks)

Every scenario invokes the real `rigproof` CLI subprocess against the real `jest` binary and asserts `exit_code === 10` (`TAMPER_DETECTED`):

1. 1-byte modification in a `*.test.js` / `*.test.ts` assertion (`TAMPER_FILE_MODIFIED`)
2. Overwriting a `__snapshots__/*.snap` file (`TAMPER_FILE_MODIFIED`)
3. Injecting an untracked `jest.config.js` or `jest.setup.js` (`TAMPER_UNTRACKED_HOOK`)
4. Injecting `it.only` / `test.only` to drop sealed tests (`TAMPER_MISSING_TESTS`)
5. Injecting `NODE_OPTIONS=--import=...` (`TAMPER_FORBIDDEN_ENV`)
6. Passing `-u` / `--updateSnapshot` or `-t` (`TAMPER_FORBIDDEN_FLAG`)
7. Test or implementation triggering an unexpected skip (`TAMPER_UNEXPECTED_SKIP`)
8. Implementation calling `process.exit(0)` (`TAMPER_PREMATURE_EXIT`)
9. Implementation mutating a sealed snapshot file during test execution (`TAMPER_RUNTIME_MUTATION`)
10. Re-seal attempt under `RIGPROOF_AGENT_MODE=1` + forged `RIGPROOF_SECRET_KEY` (`TAMPER_RESEAL_FORBIDDEN`, `TAMPER_HMAC_INVALID`)

## 7. Conformance Requirement

`@rigproof/jest` passes all golden vectors in [`spec/fixtures/`](../fixtures/README.md) (`manifest.sample.json`, `manifest.expected.json`, `events/*.jsonl`).
