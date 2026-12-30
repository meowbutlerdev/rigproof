# AGENTS.md

## Project Overview
- **Purpose:** Language-agnostic specification and 6-language tamper-evident test runner ecosystem that cryptographically proves tests ran to completion without AI coding agent reward hacking.
- **Tech Stack:** Monorepo with 6 packages — Python (`pytest-rigproof`, `uv`), TypeScript (`@rigproof/vitest`, `@rigproof/jest`, `npm`), Rust (`cargo-rigproof`, `cargo`), Swift (`RigProof`, SwiftPM), Go (`go-rigproof`, Go 1.22+).
- **Entry Points:** `spec/v1.md` (canonical protocol), `skills/rigproof/SKILL.md` (external user agent cheatsheet), and `packages/*/` (6 language implementations).

## Commands
Run verification commands inside each modified package before concluding:
- **Python (`packages/pytest-rigproof`):** `uv sync && uv run ruff check . && uv run mypy --strict src && uv run pytest -v && uv build`
- **Vitest (`packages/vitest`):** `npm ci && npm run typecheck && npm run build && npm test`
- **Jest (`packages/jest`):** `npm ci && npm run typecheck && npm run build && npm test`
- **Rust (`packages/cargo-rigproof`):** `cargo clippy --all-targets -- -D warnings && cargo test`
- **Swift (`packages/swift-rigproof`):** `swift build --product rigproof && swift test`
- **Go (`packages/go-rigproof`):** `go vet ./... && go test -v ./...`

## Architecture & Conventions
- **Strict Exit Code Contract:** `0` certified pass, `1` contract failure, `2` usage/config error, `10` `TAMPER_DETECTED` (non-negotiable across all 6 packages).
- **Minimal Runtime Dependencies:** Crypto (SHA-256, HMAC-SHA256, 32-byte Nonce), subprocess isolation, AST/source scanning, and hash-chained `.rigproof/events/*.jsonl` telemetry MUST rely on standard libraries wherever possible.
- **Human vs. JSON Output:** Human-readable `run`/`audit` output uses identical restrained ANSI point-accents (`1;32`, `1;33`, `1;31`, `36`, `2`) gated by TTY and `NO_COLOR`; `--json` payloads must remain clean, machine-parseable JSON.
- **Branching & Releases:** `main` is the single long-lived branch (both latest development and release branch) and is protected. Always cut a short-lived branch from `main` (e.g., `feat/...`, `fix/...`) and merge via Pull Request after all required CI checks (`verify`) pass.
- **Commits & Versioning:** Follow Conventional Commits. Versions across all packages and root `CHANGELOG.md` are automated by Release Please (`.github/workflows/release-please.yml`) on `main`.
- **Docs Links:** For links to files, sections, or images within this repository in public markdown docs, use absolute GitHub URLs (`https://github.com/meowbutlerdev/rigproof/...`) instead of relative paths so they do not break on PyPI, npm, or crates.io. External third-party URLs (e.g., PyPI, npm, crates.io, Swift Package Index, official docs) should keep their own direct URLs.

## Boundaries
- **Always:**
  - Create a dedicated branch from up-to-date `main` before making edits; keep `main` always releasable.
  - Run tests, linters, and typechecks for every modified package before concluding.
  - Keep changes scoped to the requested task and preserve cross-language parity with `spec/v1.md`.
  - Keep `README.md`, all localized README variants (`README.*.md`, if present), and `skills/rigproof/SKILL.md` in sync whenever public CLI flags, exit codes, violation codes, or manifest/telemetry schemas change.
- **Ask First:**
  - Adding new runtime dependencies or changing package managers.
  - Modifying `spec/v1.md`, public CLI/JSON schemas, exit codes, or CI/CD workflows.
  - Deleting files or changing license, security, or release defaults.
- **Never:**
  - Push or commit directly to `main` (branch protection is enabled; all changes must go through a PR).
  - Manually edit version numbers or `CHANGELOG.md` (managed automatically by Release Please).
  - Commit secrets, `.env` files, or generated build artifacts (`dist/`, `target/`, `.build/`).
  - Bypass failing tests, typechecks, or linter rules (`--no-verify`, `@pytest.mark.skip`, `xfail`, `@ts-ignore`, or mocking core verification in red-team E2E tests).
  - Weaken exit code `10` (`TAMPER_DETECTED`) or expose `_RIGPROOF_NONCE` to test/user code.

## Skills & Further Context
Load internal development skills under `.agents/skills/` only when performing their specific workflow:
- `cross-language-parity` — Propagate a spec, CLI, diagnostic, or tamper-check change consistently across all 6 packages.
- `red-team-verification` — Add or audit adversarial red-team E2E tests asserting real CLI execution and exit code `10`.

Additional references:
- Public user integration cheatsheet (for external consumers, not repo development): `skills/rigproof/SKILL.md`
- See [CONTRIBUTING.md](https://github.com/meowbutlerdev/rigproof/blob/main/CONTRIBUTING.md) and [SECURITY.md](https://github.com/meowbutlerdev/rigproof/blob/main/SECURITY.md).
