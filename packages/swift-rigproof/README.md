# RigProof (`packages/swift-rigproof`)

Tamper-evident test runner and cryptographic sealing harness for **SwiftPM (`swift test` — Swift Testing / XCTest)**, implementing [RigProof Spec v1](../../spec/v1.md) and the [Swift Profile](../../spec/profiles/swift.md) with **zero external Swift package dependencies**.

## Features

- **Zero external dependencies**: Pure-Swift SHA-256, HMAC-SHA256, canonical JSON, globbing, and hash-chained audit logs (`Foundation` only; works on macOS and Linux).
- **Cryptographic sealing (`rigproof seal`)**: Seals `Tests/**/*.swift`, `**/__Snapshots__/**`, `**/Fixtures/**`, `Package.swift`, `Package.resolved`, and `swift test list` canonical nodeids with optional HMAC-SHA256 (`RIGPROOF_SECRET_KEY` or `--key-file`).
- **Runtime integrity verification (`rigproof run`)**:
  - Blocks forbidden `swift test` flags (`--filter`, `--skip`, `-Xswiftc`, etc.) and environment variables (`OTHER_SWIFT_FLAGS`, `SNAPSHOT_RECORDING`, `DYLD_INSERT_LIBRARIES`, etc.).
  - Detects untracked `Tests/**/*.swift` and `Plugins/**/*.swift` hook files.
  - Verifies XCTest completion (`Executed N tests`) to catch premature `exit(0)` / `_exit(0)` reward hacking.
  - Re-hashes all sealed files after test execution to catch runtime snapshot mutation.
  - Verifies every sealed nodeid executed (`TAMPER_MISSING_TESTS`) and no unexpected `XCTSkip` occurred (`TAMPER_UNEXPECTED_SKIP`).
- **Static guard (`rigproof ast-check` / `--strict-ast`)**: Detects 7 Swift test cheating patterns while ignoring comments and string literals.
- **Hash-chained audit log (`rigproof audit`)**: Verifies `.rigproof/events/*.jsonl` integrity and summarizes seals, runs, partial runs, and tamper attempts.

## Quickstart

```bash
# Build
swift build

# 1. Initialize .rigproof/
swift run rigproof init

# 2. Seal in a trusted environment
RIGPROOF_SECRET_KEY="your-ci-secret" swift run rigproof seal --strict-ast

# 3. Verify integrity
RIGPROOF_SECRET_KEY="your-ci-secret" swift run rigproof verify --json

# 4. Run sealed tests (agent-friendly JSON)
RIGPROOF_AGENT_MODE=1 RIGPROOF_SECRET_KEY="your-ci-secret" swift run rigproof run --json

# 5. Fast debug iteration on one test (partial_run=true, not certified)
swift run rigproof run --focus DemoTests.CalcTests/testTax --json

# 6. Audit summary
swift run rigproof audit --last 20
```

## Development & Verification

```bash
cd packages/swift-rigproof
swift test
```
