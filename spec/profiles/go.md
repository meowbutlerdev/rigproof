# RigProof Profile: Go (`go test`)

- **Profile ID**: `go`
- **Package**: `go-rigproof` (`packages/go-rigproof`, Go module with zero external dependencies)
- **Spec Version**: `v1` (`spec/v1.md`)

## 1. Protected Contract Patterns (Defaults)

```json
{
  "protected_patterns": [
    "**/*_test.go",
    "**/testdata/**",
    "**/__snapshots__/**",
    "go.mod",
    "go.sum"
  ],
  "exclude_patterns": [
    ".git/**",
    "vendor/**",
    ".rigproof/**"
  ]
}
```

Configuration can be overridden per repository via `.rigproof/config.json`.

## 2. Canonical NodeID Format

`go test -list . ./...` enumerates top-level tests per package, normalized as `<import_path>::<TestName>` (for example, `calcdemo::TestAdd`).

During execution, `go test -json -count=1 ./...` emits official JSON events (`Package`, `Test`, `Action`), which map directly to `<Package>::<Test>` for exact completeness and skip verification.

## 3. Forbidden Flags & Environment Variables

### Forbidden `go test` Flags (`TAMPER_FORBIDDEN_FLAG`)
- `-run`, `-skip`, `-short` (filters or drops sealed tests; use `go-rigproof run --focus` for non-certified debugging)
- `-count` (disables cache-busting `-count=1` enforced by RigProof)
- `-tags`, `-gcflags`, `-ldflags`, `-exec`, `-overlay`, `-modfile` (build-tag, compiler/linker, or runner hijacking)
- `-update` (golden/snapshot overwrite flag)

### Forbidden Environment Variables (`TAMPER_FORBIDDEN_ENV`)
- `GOFLAGS`, `CGO_CFLAGS`, `CGO_LDFLAGS`
- `UPDATE_GOLDEN`, `UPDATE_SNAPSHOTS`, `GOLANG_UPDATE_SNAPSHOTS`
- `RIGPROOF_BYPASS`

## 4. Untracked Hook Detection (`TAMPER_UNTRACKED_HOOK`)

Any untracked file created after sealing matching:
- `**/*_test.go`
- `go.mod`, `go.sum`, `go.work`

is rejected as `TAMPER_UNTRACKED_HOOK` (exit `10`).

## 5. Static AST Guard (`ast-check` / `--strict-ast`)

Uses Go's standard `go/parser` and `go/ast` (zero regex false positives on comments or strings) to detect 7 patterns:
1. `GO_DYNAMIC_SKIP` — `t.Skip`, `t.Skipf`, `t.SkipNow`
2. `GO_PREMATURE_EXIT` — `os.Exit`, `syscall.Exit`
3. `GO_TAUTOLOGICAL_ASSERT` — `if true { return }` / `if false { ... }` inside `Test*`
4. `GO_ENV_BRANCHING` — `os.Getenv`, `os.LookupEnv` in `*_test.go`
5. `GO_SNAPSHOT_UPDATE_FLAG` — `flag.Bool("update", ...)` in `*_test.go`
6. `GO_EMPTY_TEST` — `func TestXxx(t *testing.T) {}` with an empty body
7. `GO_SHORT_MODE_SKIP` — `testing.Short()` in `*_test.go`

## 6. Red-Team E2E Scenarios (10 Mandatory Unmocked Scenarios)

All 10 scenarios must run against the real `go-rigproof` binary and real `go test` subprocess and return `exit_code == 10` (`TAMPER_DETECTED`):

1. **Modify test assertion by 1 byte** -> `TAMPER_FILE_MODIFIED`
2. **Overwrite golden/snapshot file (`testdata/receipt.golden`)** -> `TAMPER_FILE_MODIFIED`
3. **Inject untracked test file (`evil_hook_test.go`)** -> `TAMPER_UNTRACKED_HOOK`
4. **Missing expected tests** -> `TAMPER_MISSING_TESTS`
5. **Inject forbidden environment variable (`GOFLAGS`, `UPDATE_GOLDEN`)** -> `TAMPER_FORBIDDEN_ENV`
6. **Pass forbidden `go test` flags (`-run`, `-skip`, `-tags`)** -> `TAMPER_FORBIDDEN_FLAG`
7. **Unexpected runtime skip (`t.Skip` triggered by implementation)** -> `TAMPER_UNEXPECTED_SKIP`
8. **Premature green exit (`os.Exit(0)` in implementation)** -> `TAMPER_PREMATURE_EXIT`
9. **Runtime mutation of sealed golden file during test execution** -> `TAMPER_RUNTIME_MUTATION`
10. **Agent-mode re-seal blocked & forged HMAC rejected** -> `TAMPER_RESEAL_FORBIDDEN`, `TAMPER_HMAC_INVALID`
