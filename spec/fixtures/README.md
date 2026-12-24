# RigProof Spec v1 — Conformance Fixtures

Language-agnostic golden test vectors that every RigProof implementation MUST verify against to guarantee cross-language compatibility with [Core Spec v1](../v1.md).

## Files

- `manifest.sample.json`: Valid `v1.0` manifest signed with `HMAC-SHA256`.
- `manifest.expected.json`:
  - `secret_key_utf8`: Test key (`rigproof-spec-v1-test-key`).
  - `canonical_payload_utf8`: Exact canonical UTF-8 JSON bytes (sorted keys, compact separators, `ensure_ascii=False`, excluding `hmac_sha256`).
  - `expected_hmac_sha256`: Expected lowercase hex HMAC-SHA256 digest.
  - `expected_manifest_file_sha256`: Expected SHA-256 digest of `manifest.sample.json` raw bytes.
- `events/*.jsonl`: 3-event SHA-256 hash chain:
  1. `20261222T070000_00000001.jsonl` (`mode: "seal"`, `status: "PASSED"`, `prev_record_sha256: null`)
  2. `20261222T070001_00000002.jsonl` (`mode: "full"`, `status: "PASSED"`, `certified_pass: true`, linked to #1)
  3. `20261222T070002_00000003.jsonl` (`mode: "seal"`, `status: "TAMPER_DETECTED"`, `TAMPER_RESEAL_FORBIDDEN`, linked to #2)

## Conformance Checklist for New Languages

1. Parse `manifest.sample.json`, produce identical `canonical_payload_utf8`, and verify `expected_hmac_sha256` and `expected_manifest_file_sha256`.
2. Parse all files in `events/*.jsonl`, verify each `record_sha256`, and verify `prev_record_sha256` linkage in chronological order.
3. Verify audit summary counts match: `total_events=3`, `total_runs=1`, `seal_events=2`, `tamper_attempts=1`, `last_run_certified_pass=true`.
