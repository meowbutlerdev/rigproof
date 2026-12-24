---
name: red-team-verification
description: >
  Design, add, or audit adversarial red-team E2E tests for RigProof tamper detection
  across any of the 6 language packages. Use when adding a new tamper vector, fixing a
  bypass, or verifying exit code 10 enforcement. Do not use for unit-testing pure helper
  functions or for external users adopting RigProof in their own projects.
---

# Red-Team Verification Workflow

## Goal
Prove end-to-end that every tamper vector (test mutation, snapshot mutation/revert, premature `exit(0)`, dynamic skip, untracked hook injection, banned CLI/env flags, read-only re-seal attempt, HMAC mismatch/missing key) is caught by the real `rigproof` CLI binary with exit code `10` (`TAMPER_DETECTED`) and recorded in `.rigproof/events/*.jsonl`.

## Prerequisites
- Read `packages/pytest-rigproof/tests/test_adversarial_cheating.py` as the reference red-team suite.
- Locate the corresponding E2E test file in the target package (`tests/`, `Tests/`, or `*_test.go`).

## Workflow
1. **Create an Isolated Temp Project Fixture:** Inside the test's temp directory, write a minimal runnable project with a sealed test suite (`rigproof init` + `rigproof seal`).
2. **Execute the Real CLI Subprocess:** Invoke the actual compiled/installed CLI binary (`rigproof`, `cargo-rigproof`, `go-rigproof`, etc.)—never mock subprocesses, verifiers, or runner plugins.
3. **Assert Both Exit Code and Telemetry:**
   - Assert process exit code is `10` (`TAMPER_DETECTED`).
   - Parse `--json` output and assert the expected `tamper_violations` code and `certified_pass == false`.
   - Verify `.rigproof/events/*.jsonl` recorded the tamper attempt and maintains a valid SHA-256 hash chain (`rigproof audit` reports `Chain: OK` and `VERDICT: BLOCKED`).
4. **Verify Clean-State Recovery:** Confirm that reverting the tamper restores exit code `0` and `certified_pass == true`.

## Constraints
- Never mock core verification logic, manifest hashing, or subprocess execution in red-team tests.
- Never skip (`@pytest.mark.skip`, `it.skip`, `#[ignore]`, `t.Skip`) or weaken assertions to make a red-team test pass.
- Clean up read-only permissions (`chmod 644 .rigproof/manifest.json`) before temp directory teardown so CI runners do not fail cleanup.

## Verification Checklist
- [ ] New red-team scenario fails (returns `0` or wrong code) without the guard fix, and passes (returns `10`) with the fix.
- [ ] Full package test suite and linter pass locally with zero skipped tests.
- [ ] Hash-chain audit verification (`rigproof audit`) confirms `Chain: OK` after the red-team run.
