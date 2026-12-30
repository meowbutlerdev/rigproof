<!--
  PR title should follow Conventional Commits (e.g., `feat: add --json flag`, `fix: handle empty config`).
  Target branch must be `main`.
-->

## Summary

<!-- Briefly explain what this PR changes and why. -->

## Related Issues

<!-- Link related issues, e.g., `Closes #123` or `Refs #456`. Remove if not applicable. -->

- Closes #

## Type of Change

- [ ] Bug fix (`fix:`)
- [ ] New feature (`feat:`)
- [ ] Performance improvement (`perf:`)
- [ ] Refactoring / Maintenance (`refactor:` / `chore:`)
- [ ] Documentation (`docs:`)
- [ ] Breaking change (add `!` to PR title or include `BREAKING CHANGE:` footer)

## Breaking Changes & Migration Notes

<!-- If this introduces a breaking change, describe the impact and how users should migrate. Otherwise leave blank or remove. -->

## How Has This Been Tested?

<!-- Describe the tests you ran and how reviewers can verify your changes. -->

- [ ] Unit / Red-Team E2E tests (`uv run pytest -v` / `npm test` / `cargo test` / `swift test` / `go test -v ./...`)
- [ ] Linter / Formatter / Typecheck (`ruff` + `mypy --strict` / `npm run typecheck` / `cargo clippy` / `go vet`)
- [ ] Manual verification (describe steps below)

## Checklist

- [ ] Branch is cut from up-to-date `main` and targets `main`.
- [ ] PR is focused on a single, well-scoped change.
- [ ] All tests, linters, and build checks pass locally.
- [ ] Public docs ([README.md](https://github.com/meowbutlerdev/rigproof/blob/main/README.md), all localized `README.*.md` if present, `spec/v1.md`, and `skills/rigproof/SKILL.md` as applicable) are kept in sync if public behavior changed.
- [ ] I did **not** manually edit version numbers or `CHANGELOG.md` (handled by Release Please).
