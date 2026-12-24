# Contributing to RigProof

First off, thank you for considering contributing to **RigProof**! Contributions of all kinds help make this project better for everyone.

Following these guidelines helps communicate that you respect the time of the maintainers managing this project. In return, we will reciprocate that respect when reviewing your issues, discussing ideas, and helping finalize your pull requests.

> **Before making a major change**, please open an issue or start a discussion first to align on the scope and approach. This saves you time and ensures your work fits the project's direction.

## Code of Conduct

This project and everyone participating in it are governed by our [Code of Conduct](https://github.com/meowbutlerdev/rigproof/blob/main/CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code. Please report unacceptable behavior to `meowbutlerdev@gmail.com`.

## Ways to Contribute

We welcome many forms of contribution—not just code:

- Reporting bugs and triaging existing issues
- Improving documentation, examples, or translations
- Suggesting enhancements and sharing feedback
- Submitting code fixes, red-team test cases, and new features

### What Doesn't Belong in the Issue Tracker

Please do **not** use GitHub Issues for general support or usage questions. Instead, use [GitHub Discussions](https://github.com/meowbutlerdev/rigproof/discussions).

## Security Vulnerabilities

**Please do not report security vulnerabilities through public GitHub Issues or Pull Requests.**

If you discover a security issue, follow the private reporting instructions in our [Security Policy](https://github.com/meowbutlerdev/rigproof/blob/main/SECURITY.md).

## Reporting a Bug

Before creating a bug report, please search existing issues to avoid duplicates. When filing a new report, use our **Bug Report** issue form and include:

1. **Version:** Which version and package of `RigProof` are you using?
2. **Environment:** Operating system, runtime/test runner version, and relevant setup details.
3. **Steps to reproduce:** Minimal, clear steps to trigger the issue.
4. **Expected behavior:** What you expected to happen.
5. **Actual behavior:** What actually happened (include error messages, logs, or screenshots).

## Suggesting an Enhancement

> **Project Philosophy:** Keep runtime dependencies minimal and enforce the RigProof v1 exit-code (`0/1/2/10`), canonical manifest, and tamper-detection contract consistently across all 6 language implementations.

When proposing a new feature or enhancement, open an issue using our **Feature Request** form describing:

- **The problem or use case:** Why is this change needed?
- **Proposed solution:** How should it work from a user's perspective?
- **Alternatives considered:** Any workarounds or other approaches you explored.

## Your First Contribution

Unsure where to start? Look for issues labeled:

- `good first issue` — Self-contained tasks suited for newcomers.
- `help wanted` — Issues that need extra attention and community help.

### Small & Obvious Fixes

For minor changes that do not alter functionality—such as fixing typos, grammar, broken links, formatting, or comments—you do not need to open an issue first. Feel free to submit a Pull Request directly.

## Pull Request Process

### Branching Model

This repository uses a **single-branch (`main`) workflow**:

- `main` is both the latest integration branch and the release branch—it must remain releasable at all times.
- **`main` is protected:** direct pushes and force pushes are disabled. Every change—including maintainer changes—must be made on a separate short-lived branch cut from `main` and merged via a Pull Request.
- Use descriptive branch prefixes: `feat/`, `fix/`, `docs/`, `refactor/`, `test/`, or `chore/` (e.g., `feat/add-json-output`).

### Step-by-Step Workflow

1. **Fork & Clone** the repository, sync with the latest `main`, and create a dedicated branch off `main`:
   ```bash
   git checkout main
   git pull origin main
   git checkout -b feat/short-description
   ```
2. **Set up & Make your changes** following the project's coding style and RigProof v1 invariants.
3. **Write & Run tests** in each modified package to ensure existing unit and E2E red-team tests pass:
   ```bash
   # Python (pytest-rigproof)
   cd packages/pytest-rigproof && uv sync && uv run ruff check . && uv run mypy --strict src && uv run pytest -v

   # TypeScript / JS (@rigproof/vitest, @rigproof/jest)
   cd packages/vitest && npm ci && npm run typecheck && npm run build && npm test
   cd packages/jest && npm ci && npm run typecheck && npm run build && npm test

   # Rust (cargo-rigproof)
   cd packages/cargo-rigproof && cargo clippy --all-targets -- -D warnings && cargo test

   # Swift (RigProof SwiftPM)
   cd packages/swift-rigproof && swift build --product rigproof && swift test

   # Go (go-rigproof)
   cd packages/go-rigproof && go vet ./... && go test -v ./...
   ```
4. **Update documentation** ([README.md](https://github.com/meowbutlerdev/rigproof/blob/main/README.md), `spec/v1.md`, or `skills/rigproof/SKILL.md`) if your change affects public APIs, CLI flags, exit codes, environment variables, or configuration. Do **not** manually edit version numbers or `CHANGELOG.md`—they are managed automatically by Release Please.
5. **Submit a Pull Request** targeting `main` using the PR template, with a Conventional Commit title, a summary of what changed and why, and a link to any related issue (e.g., `Closes #123`).

### PR Checklist

Before requesting a review, please confirm that:

- [ ] Your branch was created from an up-to-date `main` and targets `main`.
- [ ] Your PR focuses on a single, well-scoped change.
- [ ] Your PR title / commits follow [Conventional Commits](https://www.conventionalcommits.org/).
- [ ] No unnecessary build artifacts, debug logs, or unused dependencies are left behind.
- [ ] All tests and linters pass locally.
- [ ] Relevant documentation has been updated (leave `CHANGELOG.md` and version numbers to Release Please).

### Code Review & Merge Policy

- The maintainer typically reviews new Pull Requests within **5 business days**.
- Because `main` is protected, every PR must pass all required CI status checks (`verify`) and maintainer review before merging.
- PRs are merged into `main` via **Squash and merge**—ensure the PR title follows Conventional Commits so Release Please generates accurate release notes and SemVer bumps.
- If feedback is requested and there is no response for **14 days**, we may close the PR as stale (you are always welcome to reopen it when ready).
- Versioning follows [SemVer](https://semver.org/) and both version numbers and `CHANGELOG.md` are managed automatically by Release Please on `main`—do not edit them manually in your PR.

## Conventions

- **Code Style:** Follow each package's linter/typechecker (`ruff` + `mypy --strict`, `tsc --noEmit`, `cargo clippy -- -D warnings`, `go vet`, `swift test`).
- **Commit Messages:** We follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `perf:`, `docs:`, `refactor:`, `test:`, `chore:`, etc.—use `!` or `BREAKING CHANGE:` for breaking changes).
- **Legal:** By submitting a contribution, you agree that your work will be licensed under the project's [MIT License](https://github.com/meowbutlerdev/rigproof/blob/main/LICENSE).

## Community

Have questions or want to discuss ideas with other contributors? Join us here:

- [GitHub Discussions](https://github.com/meowbutlerdev/rigproof/discussions)
