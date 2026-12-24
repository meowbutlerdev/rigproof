# cargo-rigproof

**Rust / `cargo test` implementation of [RigProof Core Spec v1](../../spec/v1.md) and the [Cargo Runner Profile](../../spec/profiles/cargo.md).**

`cargo-rigproof` is built with **zero external crate dependencies** (100% Rust standard library, including FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and canonical RFC 8259 JSON) to cryptographically prove your sealed Rust test suite executed to completion without AI coding agent reward hacking.

## Features (`v0.1.0`)

- **Strict Exit Code Contract**: `0` pass, `1` contract failure, `2` usage error, `10` `TAMPER_DETECTED`
- **6 CLI Subcommands (`cargo rigproof` / `cargo-rigproof`)**: `init`, `seal`, `verify`, `run`, `ast-check`, `audit`
- **Manifest Sealing & HMAC-SHA256 Signing**: Cross-language canonical JSON (`spec/fixtures/` compatible), SHA-256 file sealing, `cargo test -- --list` / `--ignored` collection, and `RIGPROOF_SECRET_KEY` / `--key-file` HMAC verification
- **Re-Seal Lock**: Blocks re-sealing under `RIGPROOF_AGENT_MODE=1`, external manifests, and read-only (`chmod 444`) manifests (`TAMPER_RESEAL_FORBIDDEN`)
- **Pre-Run & Post-Run Verification**: Detects 1-byte test/snapshot edits (`TAMPER_FILE_MODIFIED`), runtime mutations (`TAMPER_RUNTIME_MUTATION`), and untracked `build.rs` / `.cargo/config.toml` / `rust-toolchain*` hooks (`TAMPER_UNTRACKED_HOOK`)
- **CLI Flag & Environment Sanitizer**: Blocks `--skip`, `--exact`, `--ignored`, `--include-ignored`, `--test`, `--lib`, `--bin`, `--doc`, `--no-run`, `--manifest-path`, `--target-dir`, `--config`, `--features`, and `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC`, `CARGO_TARGET_DIR`, `INSTA_UPDATE`
- **Isolated Runner & Completion Proof**: Verifies every executed `cargo test` binary emits a `test result:` completion summary (catching `std::process::exit(0)` as `TAMPER_PREMATURE_EXIT`), checks full-run completeness (`TAMPER_MISSING_TESTS`), and blocks unexpected `#[ignore]` skips (`TAMPER_UNEXPECTED_SKIP`)
- **7-Pattern Static Guard (`ast-check`)**: Detects `#[ignore]`, conditional env-skip returns, `assert!(true)` / `assert_eq!(x, x)`, empty `#[test]` bodies, `catch_unwind`, `process::exit`/`process::abort`, and `INSTA_UPDATE`/`RIGPROOF_*` env mutations
- **Hash-Chained Audit Log**: Conflict-free `.rigproof/events/*.jsonl` audit trail with direct `.git/HEAD` fallback and bounded 3-element diagnostics (`contract`, `diff`, `recovery_action`)

## Quickstart

```bash
# Install from workspace
cargo install --path packages/cargo-rigproof

# 1. Initialize .rigproof/ directory
cargo rigproof init

# 2. Seal tests, snapshots, Cargo.toml, and expected nodeids (trusted environment)
RIGPROOF_SECRET_KEY="your-ci-secret" cargo rigproof seal --strict-ast

# 3. Fast integrity check (no test execution)
RIGPROOF_SECRET_KEY="your-ci-secret" cargo rigproof verify

# 4. Run sealed tests (agent-friendly JSON output)
RIGPROOF_AGENT_MODE=1 RIGPROOF_SECRET_KEY="your-ci-secret" cargo rigproof run --json

# 5. Fast debug iteration on a single failing test (partial_run=true, not certified)
cargo rigproof run --focus tests/calc_test.rs::test_tax --json

# 6. PR review audit summary
cargo rigproof audit --last 20
```

## Development & Verification

```bash
cd packages/cargo-rigproof
cargo clippy --all-targets -- -D warnings
cargo test
```

`cargo test` runs `spec/fixtures/` cross-language golden vector conformance tests, unit tests, and all 10 unmocked red-team E2E scenarios against real `cargo test` (`tests/adversarial_cheating.rs`).
