# RigProof Profile: Swift (`swift test` — Swift Testing / XCTest)

- **Profile ID**: `swift`
- **Package**: `RigProof` (SwiftPM — executable `rigproof`, library `RigProofCore`)
- **Spec Version**: `v1` (`spec/v1.md`)

## 1. Protected Contract Patterns (Defaults)

```json
{
  "protected_patterns": [
    "Tests/**/*.swift",
    "**/__Snapshots__/**",
    "**/__snapshots__/**",
    "**/Fixtures/**",
    "**/fixtures/**",
    "Package.swift",
    "Package.resolved"
  ],
  "exclude_patterns": [
    ".git/**",
    ".build/**",
    ".swiftpm/**",
    ".rigproof/**",
    "DerivedData/**"
  ]
}
```

Configuration can be overridden per repository via `.rigproof/config.json`.

## 2. Canonical NodeID Format

`swift test list` enumerates XCTest methods as `<TargetName>.<TestClassName>/<testMethodName>` (for example, `DemoTests.CalcTests/testAdd`).

During execution, XCTest prints:
- macOS: `Test Case '-[DemoTests.CalcTests testAdd]' passed (0.001 seconds).`
- Linux: `Test Case 'CalcTests.testAdd' passed (0.001 seconds).`

RigProof normalizes both discovery and execution into the canonical `Target.Suite/testMethod` (or `Suite/testMethod` when target prefix is absent) format so `manifest.expected_nodeids` matches executed test cases deterministically across macOS and Linux.

## 3. Forbidden Flags & Environment Variables

### Forbidden `swift test` Flags (`TAMPER_FORBIDDEN_FLAG`)
- `--filter`, `--skip` (drops sealed tests; use `rigproof run --focus` for non-certified debugging)
- `-Xswiftc`, `-Xcc`, `-Xcxx`, `-Xlinker` (compiler/linker flag injection, e.g. `-D` conditional compilation bypass)
- `--disable-xctest`, `--disable-swift-testing`, `--skip-build`
- `--scratch-path` (redirects build artifacts outside verified workspace)

### Forbidden Environment Variables (`TAMPER_FORBIDDEN_ENV`)
- `SWIFT_FLAGS`, `OTHER_SWIFT_FLAGS`
- `SNAPSHOT_RECORDING`, `RECORD_SNAPSHOTS`, `IS_RECORDING`
- `DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`
- `RIGPROOF_BYPASS`

## 4. Untracked Hook Detection (`TAMPER_UNTRACKED_HOOK`)

Any untracked file created after sealing matching:
- `Tests/**/*.swift`
- `Plugins/**/*.swift`
- `Package.swift`, `Package.resolved`

is rejected as `TAMPER_UNTRACKED_HOOK` (exit `10`).

## 5. Static AST / Source Guard Patterns (`ast-check` / `--strict-ast`)

1. `XCTSkip` / `XCTSkipIf` / `XCTSkipUnless` / `.disabled(` — dynamic test skipping
2. `XCTExpectFailure` — swallowing failing assertions
3. `exit(` / `Darwin.exit(` / `Glibc.exit(` / `_exit(` — premature green process exit
4. Tautological assertions (`XCTAssert(true)`, `XCTAssertTrue(true)`, `XCTAssertFalse(false)`)
5. Snapshot recording overrides (`isRecording = true`, `record = true`, `withSnapshotTesting(record:`)
6. Environment-dependent branching in tests (`ProcessInfo.processInfo.environment`, `getenv(`)
7. Empty test methods (`func test...() { }`)

## 6. Red-Team E2E Scenarios (10 Mandatory Unmocked Scenarios)

All 10 scenarios must run against the real `rigproof` binary and real `swift test` subprocess and return `exit_code == 10` (`TAMPER_DETECTED`):

1. **Modify test assertion by 1 byte** -> `TAMPER_FILE_MODIFIED`
2. **Overwrite snapshot file** -> `TAMPER_FILE_MODIFIED`
3. **Inject untracked test/plugin hook (`Tests/.../Hook.swift` or `Plugins/...`)** -> `TAMPER_UNTRACKED_HOOK`
4. **Filter/drop expected tests (tampered manifest or missing test)** -> `TAMPER_MISSING_TESTS`
5. **Inject forbidden environment variable (`OTHER_SWIFT_FLAGS`, `SNAPSHOT_RECORDING`)** -> `TAMPER_FORBIDDEN_ENV`
6. **Pass forbidden `swift test` flags (`--filter`, `-Xswiftc`)** -> `TAMPER_FORBIDDEN_FLAG`
7. **Unexpected runtime skip (`XCTSkip` triggered by implementation/test)** -> `TAMPER_UNEXPECTED_SKIP`
8. **Premature green exit (`exit(0)` / `_exit(0)` in implementation)** -> `TAMPER_PREMATURE_EXIT`
9. **Runtime mutation of sealed snapshot during test execution** -> `TAMPER_RUNTIME_MUTATION`
10. **Agent-mode re-seal blocked & forged HMAC rejected** -> `TAMPER_RESEAL_FORBIDDEN`, `TAMPER_HMAC_INVALID`
