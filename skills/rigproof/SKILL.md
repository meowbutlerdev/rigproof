---
name: rigproof
description: Run tamper-evident sealed test suites with rigproof, distinguish TAMPER_DETECTED (exit 10) from CONTRACT_FAILURE (exit 1), iterate with --focus, and certify full passes without modifying sealed tests.
---

# Using `rigproof` in Coding Agent Workflows

This project seals tests, snapshots, hooks, and test configs with `rigproof`. Treat all sealed files as **read-only contracts**.

## Standard Loop

1. **Run the sealed suite in JSON mode**:
   ```bash
   rigproof run --json
   ```
2. **Branch strictly on exit code**:
   - **`0` (`PASSED`, `certified_pass: true`)**: Contract satisfied. Stop and report.
   - **`1` (`FAILED` / `CONTRACT_FAILURE`)**: Seal is intact; implementation failed a test contract. Read each item's `contract`, `diff`, and `recovery_action` in `diagnostics`.
   - **`10` (`TAMPER_DETECTED`)**: Integrity violation (modified test/snapshot, untracked hook, forbidden flag/env, runtime skip, premature exit, or re-seal attempt). **Never retry with bypass flags or `rigproof seal`.** Immediately run the `recovery_action` command (e.g., `git checkout -- <file>` or `rm -f <hook>`) and confirm with `rigproof verify --json`.
     - If the only violation is `TAMPER_HMAC_KEY_REQUIRED`, the manifest is HMAC-signed and requires `RIGPROOF_SECRET_KEY` or `--key-file`. **Never hunt for or reuse secrets from local scripts or config files.** Report the code change and ask the user to run `rigproof run` with their key (or re-seal unsigned with `chmod 444 .rigproof/manifest.json` for local agent sessions).
   - **`2`**: Missing manifest or CLI usage error; escalate to the user instead of re-sealing.
3. **Fast debug iteration with `--focus`**:
   ```bash
   rigproof run --focus tests/test_module.py::test_case --json
   ```
   - Fix **implementation code only** (never edit sealed tests or snapshots).
   - `--focus` sets `partial_run: true` and `certified_pass: false`—it is **never** a final pass.
4. **Certify before finishing**:
   - Always finish with a full, unfiltered run:
     ```bash
     rigproof run --json
     ```
   - Confirm `exit_code == 0` and `certified_pass == true` before claiming completion.
