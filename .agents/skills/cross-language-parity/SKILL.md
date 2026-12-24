---
name: cross-language-parity
description: >
  Propagate a RigProof v1 specification, CLI flag, output format, or tamper-detection
  change consistently across all 6 language implementations (Python, Vitest, Jest, Rust,
  Swift, Go). Use when updating shared behavior, exit codes, violation codes, human/JSON
  output, or manifest/telemetry schemas. Do not use for isolated single-package bug fixes
  or external user setup of RigProof.
---

# Cross-Language Parity Workflow

## Goal
Ensure any shared protocol, CLI, diagnostic, or tamper-detection change is implemented identically across all 6 packages, documented in `spec/v1.md` and `skills/rigproof/SKILL.md`, and verified with passing unit + red-team E2E suites.

## Prerequisites
- Read `spec/v1.md` to confirm the canonical contract before editing any package.
- Inspect the reference implementation in `packages/pytest-rigproof/src/pytest_rigproof/` before porting changes to sibling packages.

## Workflow
1. **Update Canonical Spec First:** Reflect any new exit code, violation code, manifest field, or JSON output key in `spec/v1.md`.
2. **Apply Changes Across All 6 Packages:**
   - Python: `packages/pytest-rigproof/src/pytest_rigproof/`
   - Vitest: `packages/vitest/src/`
   - Jest: `packages/jest/src/`
   - Rust: `packages/cargo-rigproof/src/`
   - Swift: `packages/swift-rigproof/Sources/RigProof/`
   - Go: `packages/go-rigproof/internal/rigproof/`
3. **Preserve Exact Cross-Language Invariants:**
   - Canonical JSON sorting and HMAC-SHA256 payloads must match byte-for-byte across languages.
   - Human-readable output must use identical restrained ANSI point-accents (`1;32`, `1;33`, `1;31`, `36`, `2`), respect TTY and `NO_COLOR`, and never alter `--json` output.
   - Audit hash-chain events in `.rigproof/events/*.jsonl` must preserve deterministic ordering even for same-second runs.
4. **Sync External Cheatsheet:** Update `skills/rigproof/SKILL.md` if CLI flags, environment variables, or violation codes changed.

## Constraints
- Never introduce new third-party runtime dependencies for formatting, hashing, or subprocess execution.
- Never silently diverge a violation code name or exit code between languages.
- Do not edit version numbers or `CHANGELOG.md` manually (handled by Release Please).

## Verification Checklist
- [ ] `packages/pytest-rigproof`: `uv run ruff check . && uv run mypy --strict src && uv run pytest -v`
- [ ] `packages/vitest`: `npm run typecheck && npm run build && npm test`
- [ ] `packages/jest`: `npm run typecheck && npm run build && npm test`
- [ ] `packages/cargo-rigproof`: `cargo clippy --all-targets -- -D warnings && cargo test`
- [ ] `packages/swift-rigproof`: `swift build --product rigproof && swift test`
- [ ] `packages/go-rigproof`: `go vet ./... && go test -v ./...`
- [ ] `spec/v1.md` and `skills/rigproof/SKILL.md` match the implemented behavior.
