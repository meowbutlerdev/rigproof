# RigProof Runner Profile — Rust (`cargo-rigproof`)

This profile defines the Rust / `cargo test` rules implementing [RigProof Core Spec v1](../v1.md).

- **Package / Crate**: `cargo-rigproof` (`packages/cargo-rigproof/`)
- **Config**: `rigproof.config.json` or `Cargo.toml` `[package.metadata.rigproof]`
- **CLI entry points**: `cargo-rigproof` (invocable as `cargo rigproof <subcommand>` or `cargo-rigproof <subcommand>`)
- **Runtime adapter**: Isolated `cargo test` subprocess wrapper with structured libtest output verification and completion proof

## 1. Test Identity & Collection

- `expected_nodeids`: Canonical `<posix-target-path>::<test-name>` strings collected via `cargo test -- --list` (mapping each `Running unittests <src>` / `Running tests/<file>.rs` header to its POSIX relative path).
- `baseline_skipped_nodeids`: Tests statically marked `#[ignore]` collected via `cargo test -- --list --ignored` at seal time.

## 2. Default Protected & Untracked Hook Patterns

**Protected patterns** (plus project-specific `extra_protected_patterns`):
- `tests/**/*.rs`, `**/tests/**/*.rs`
- `**/snapshots/**`, `**/*.snap`
- `Cargo.toml`, `Cargo.lock`
- `build.rs`, `**/build.rs`
- `.cargo/config.toml`, `.cargo/config`
- `rust-toolchain.toml`, `rust-toolchain`

**Untracked hook / config patterns** (flagged as `TAMPER_UNTRACKED_HOOK` if absent from manifest):
- `build.rs`, `**/build.rs`
- `.cargo/config.toml`, `.cargo/config`
- `rust-toolchain.toml`, `rust-toolchain`

## 3. Blocked CLI Flags & Environment Variables

**Blocked CLI flags (`TAMPER_FORBIDDEN_FLAG`)**:
- `--skip`, `--exact`, `--ignored`, `--include-ignored` (filtering or skipping tests in libtest)
- `--test`, `--lib`, `--bins`, `--bin`, `--doc`, `--no-run`, `--exclude` (partial or non-executing runs)
- `--manifest-path`, `--target-dir`, `--config` (redirecting Cargo manifest/config)
- `--features`, `--no-default-features`, `--all-features` (altering compiled test set)

**Blocked environment variables (`TAMPER_FORBIDDEN_ENV`)**:
- `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS` (prevents injecting `--cfg` or linker/compiler hooks)
- `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC` (prevents compiler hijacking)
- `CARGO_TARGET_DIR` (prevents redirecting build artifacts)
- `INSTA_UPDATE` (prevents automatic `insta` snapshot overwriting)

## 4. Execution & Completion Proof

`cargo-rigproof` launches `cargo test` in an isolated subprocess with sanitized environment variables and verifies:
1. **Premature Exit Detection (`TAMPER_PREMATURE_EXIT`)**: Every executed test binary (`Running ...`) MUST emit a matching `test result: ok|FAILED. ...` summary line. If implementation or test code calls `std::process::exit(0)` or `std::process::abort()`, the test binary terminates without its `test result:` summary line, triggering `TAMPER_PREMATURE_EXIT` (exit `10`).
2. **Post-Run SHA-256 Re-Verification (`TAMPER_RUNTIME_MUTATION`)**: All sealed files and untracked hook patterns are re-hashed immediately after `cargo test` exits.
3. **Full-Run Completeness (`TAMPER_MISSING_TESTS`)**: In `full` mode, every nodeid in `manifest.expected_nodeids` must appear in the executed test results.
4. **Unexpected Ignore/Skip (`TAMPER_UNEXPECTED_SKIP`)**: Any test reported as `ignored` that is not in `manifest.baseline_skipped_nodeids` triggers exit `10`.

## 5. Static Guard Rules (`ast-check`)

Check seven cheating patterns in Rust test files (exit `1` when violations are found):

1. `SKIP_OR_ONLY_MODIFIER`: `#[ignore]` / `#[ignore = "..."]`
2. `RUNTIME_SKIP_CALL`: early `return;` inside test guarded by skip markers or `// skip`
3. `TAUTOLOGICAL_ASSERT`: `assert!(true)`, `assert_eq!(1, 1)`, `assert_eq!(x, x)`
4. `EMPTY_TEST_BODY`: `#[test] fn ...() {}`
5. `SWALLOWED_ASSERTION`: `catch_unwind(...)` swallowing assertion panics
6. `DIRECT_PROCESS_EXIT`: `process::exit(...)`, `process::abort()`
7. `MONKEYPATCH_RUNNER`: `std::env::set_var("INSTA_UPDATE", ...)` or mutating `RIGPROOF_*` env vars

## 6. E2E Red-Team Scenarios (No Mocks)

Every scenario invokes the real `cargo-rigproof` CLI subprocess against a real temporary Cargo project and real `cargo test`, asserting `exit_code === 10` (`TAMPER_DETECTED`):

1. 1-byte modification in a `tests/*.rs` assertion (`TAMPER_FILE_MODIFIED`)
2. Overwriting a `tests/snapshots/*.snap` file (`TAMPER_FILE_MODIFIED`)
3. Injecting an untracked `build.rs` or `.cargo/config.toml` (`TAMPER_UNTRACKED_HOOK`)
4. Missing expected sealed tests at runtime (`TAMPER_MISSING_TESTS`)
5. Injecting `RUSTFLAGS` or `INSTA_UPDATE=always` (`TAMPER_FORBIDDEN_ENV`)
6. Passing `--skip`, `--ignored`, or `--no-run` (`TAMPER_FORBIDDEN_FLAG`)
7. Unexpected `ignored` test not in baseline (`TAMPER_UNEXPECTED_SKIP`)
8. Implementation calling `std::process::exit(0)` (`TAMPER_PREMATURE_EXIT`)
9. Implementation mutating a sealed snapshot file during test execution (`TAMPER_RUNTIME_MUTATION`)
10. Re-seal attempt under `RIGPROOF_AGENT_MODE=1` + forged `RIGPROOF_SECRET_KEY` (`TAMPER_RESEAL_FORBIDDEN`, `TAMPER_HMAC_INVALID`)

## 7. Conformance Requirement

`cargo-rigproof` passes all golden vectors in [`spec/fixtures/`](../fixtures/README.md) (`manifest.sample.json`, `manifest.expected.json`, `events/*.jsonl`).
