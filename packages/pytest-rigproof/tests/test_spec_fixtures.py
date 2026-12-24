"""Conformance tests verifying pytest-rigproof against shared spec/fixtures/ vectors."""

from __future__ import annotations

import json
from pathlib import Path

from pytest_rigproof.core.manifest import (
    canonical_manifest_payload,
    compute_manifest_hmac,
    sha256_bytes,
    verify_manifest_hmac,
)
from pytest_rigproof.core.telemetry import verify_record_sha256
from pytest_rigproof.models import AuditRecord, Manifest

_FIXTURES_DIR = Path(__file__).resolve().parents[3] / "spec" / "fixtures"


def test_spec_fixture_manifest_hmac_and_canonical_json() -> None:
    sample_path = _FIXTURES_DIR / "manifest.sample.json"
    expected_path = _FIXTURES_DIR / "manifest.expected.json"

    raw = sample_path.read_bytes()
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    manifest = Manifest.model_validate_json(raw)
    secret_key = str(expected["secret_key_utf8"]).encode("utf-8")

    assert sha256_bytes(raw) == expected["expected_manifest_file_sha256"]
    assert canonical_manifest_payload(manifest).decode("utf-8") == (
        expected["canonical_payload_utf8"]
    )
    assert compute_manifest_hmac(manifest, secret_key) == expected["expected_hmac_sha256"]
    assert verify_manifest_hmac(manifest, secret_key) is True


def test_spec_fixture_audit_event_hash_chain() -> None:
    events_dir = _FIXTURES_DIR / "events"
    paths = sorted(events_dir.glob("*.jsonl"))
    assert len(paths) == 3

    records = [AuditRecord.model_validate_json(p.read_text(encoding="utf-8")) for p in paths]
    for rec in records:
        assert verify_record_sha256(rec) is True

    assert records[0].prev_record_sha256 is None
    assert records[1].prev_record_sha256 == records[0].record_sha256
    assert records[2].prev_record_sha256 == records[1].record_sha256
    assert [r.mode for r in records] == ["seal", "full", "seal"]
    assert [r.status for r in records] == ["PASSED", "PASSED", "TAMPER_DETECTED"]
    assert records[1].certified_pass is True
