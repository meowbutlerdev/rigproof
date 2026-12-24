# go-rigproof (`packages/go-rigproof`)

Tamper-evident test runner and cryptographic sealing harness for **Go (`go test`)**, implementing [RigProof Spec v1](../../spec/v1.md) and the [Go Profile](../../spec/profiles/go.md) with **zero external Go module dependencies**.

## Features

- **Zero external dependencies**: Uses only the Go standard library (`crypto/sha256`, `crypto/hmac`, `go/parser`, `go/ast`, `encoding/json`, `os/exec`).
- **True Go AST Guard (`go-rigproof ast-check` / `--strict-ast`)**: Uses `go/parser` and `go/ast` to detect 7 Go test cheating patterns with zero false positives on comments or string literals.
- **Cryptographic sealing (`go-rigproof seal`)**: Seals `**/*_test.go`, `**/testdata/**`, `**/__snapshots__/**`, `go.mod`, `go.sum`, and `go test -list . ./...` canonical nodeids (`<import_path>::<TestName>`) with optional HMAC-SHA256.
- **Runtime integrity verification (`go-rigproof run`)**:
  - Enforces cache-busting `go test -json -count=1 ./...`.
  - Blocks forbidden `go test` flags (`-run`, `-skip`, `-short`, `-count`, `-tags`, `-update`, etc.) and environment variables (`GOFLAGS`, `UPDATE_GOLDEN`, etc.).
  - Detects untracked `*_test.go` / `go.work` files.
  - Verifies structured `go test -json` completion events to catch premature `os.Exit(0)` reward hacking.
  - Re-hashes all sealed files after test execution to catch runtime golden/snapshot mutation.
  - Verifies every sealed nodeid executed (`TAMPER_MISSING_TESTS`) and no unexpected `t.Skip()` occurred (`TAMPER_UNEXPECTED_SKIP`).
- **Hash-chained audit log (`go-rigproof audit`)**: Verifies `.rigproof/events/*.jsonl` integrity and summarizes seals, runs, partial runs, and tamper attempts.

## Quickstart

```bash
# Build
go build -o go-rigproof ./cmd/go-rigproof

# 1. Initialize .rigproof/
./go-rigproof init

# 2. Seal in a trusted environment
RIGPROOF_SECRET_KEY="your-ci-secret" ./go-rigproof seal --strict-ast

# 3. Verify integrity
RIGPROOF_SECRET_KEY="your-ci-secret" ./go-rigproof verify --json

# 4. Run sealed tests (agent-friendly JSON)
RIGPROOF_AGENT_MODE=1 RIGPROOF_SECRET_KEY="your-ci-secret" ./go-rigproof run --json

# 5. Fast debug iteration on one test (partial_run=true, not certified)
./go-rigproof run --focus calcdemo::TestTax --json

# 6. Audit summary
./go-rigproof audit --last 20
```

## Development & Verification

```bash
cd packages/go-rigproof
go vet ./...
go test -v ./...
```
