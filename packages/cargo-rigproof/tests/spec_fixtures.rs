//! Conformance tests against language-agnostic golden vectors in `spec/fixtures/`.

use std::fs;
use std::path::PathBuf;

use cargo_rigproof::core::manifest::{
    canonical_manifest_payload, compute_manifest_hmac, load_manifest, verify_manifest_hmac,
};
use cargo_rigproof::core::telemetry::{compute_record_hash_json, summarize_audit};
use cargo_rigproof::crypto::timing_safe_eq_hex;
use cargo_rigproof::json::parse_json;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("spec")
        .join("fixtures")
}

#[test]
fn spec_fixture_manifest_hmac_and_canonical_json_match_reference() {
    let dir = fixtures_dir();
    let sample_path = dir.join("manifest.sample.json");
    let expected_raw = fs::read_to_string(dir.join("manifest.expected.json")).unwrap();
    let expected = parse_json(&expected_raw).unwrap();

    let (manifest, manifest_file_sha256) = load_manifest(&sample_path).unwrap();
    let payload = canonical_manifest_payload(&manifest);
    let payload_utf8 = String::from_utf8(payload).unwrap();

    assert_eq!(
        payload_utf8,
        expected
            .get("canonical_payload_utf8")
            .unwrap()
            .as_str()
            .unwrap()
    );
    assert_eq!(
        manifest_file_sha256,
        expected
            .get("expected_manifest_file_sha256")
            .unwrap()
            .as_str()
            .unwrap()
    );

    let key = expected.get("secret_key_utf8").unwrap().as_str().unwrap();
    let computed_hmac = compute_manifest_hmac(&manifest, key.as_bytes());
    assert_eq!(
        computed_hmac,
        expected.get("expected_hmac_sha256").unwrap().as_str().unwrap()
    );
    assert!(verify_manifest_hmac(&manifest, key.as_bytes()));
    assert!(!verify_manifest_hmac(&manifest, b"wrong-key"));
}

#[test]
fn spec_fixture_audit_event_hash_chain_and_summary_match_spec_v1() {
    let dir = fixtures_dir();
    let events_dir = dir.join("events");
    let mut files: Vec<PathBuf> = fs::read_dir(&events_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
        .collect();
    files.sort();
    assert!(files.len() >= 2);

    // Copy into a temp project's .rigproof/events/ and run summarize_audit.
    let tmp = std::env::temp_dir().join(format!(
        "rigproof_cargo_spec_fixture_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    let target_events = tmp.join(".rigproof").join("events");
    fs::create_dir_all(&target_events).unwrap();

    for f in &files {
        let raw = fs::read_to_string(f).unwrap();
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            let parsed = parse_json(line).unwrap();
            let stored = parsed.get("record_sha256").unwrap().as_str().unwrap();
            let computed = compute_record_hash_json(&parsed);
            assert!(
                timing_safe_eq_hex(stored, &computed),
                "hash mismatch in {:?}",
                f
            );
        }
        fs::copy(f, target_events.join(f.file_name().unwrap())).unwrap();
    }

    let summary = summarize_audit(&tmp, 20, None);
    assert!(summary.integrity_ok);
    assert!(summary.corrupted_files.is_empty());
    assert_eq!(summary.total_events, files.len());
    assert!(summary.last_run_certified_pass);

    let _ = fs::remove_dir_all(&tmp);
}
