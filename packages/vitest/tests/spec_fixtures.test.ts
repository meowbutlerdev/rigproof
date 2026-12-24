/** Conformance tests verifying @rigproof/vitest against shared spec/fixtures/ vectors. */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { sha256Bytes } from "../src/core/canonical.ts";
import {
  canonicalManifestPayload,
  computeManifestHmac,
  verifyManifestHmac,
} from "../src/core/manifest.ts";
import { summarizeAudit, verifyRecordSha256 } from "../src/core/telemetry.ts";
import type { AuditRecord, Manifest } from "../src/models.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.resolve(__dirname, "../../../spec/fixtures");

test("spec fixture manifest HMAC and canonical JSON match Python reference", () => {
  const samplePath = path.join(FIXTURES_DIR, "manifest.sample.json");
  const expectedPath = path.join(FIXTURES_DIR, "manifest.expected.json");

  const raw = fs.readFileSync(samplePath);
  const expected = JSON.parse(fs.readFileSync(expectedPath, "utf-8")) as {
    secret_key_utf8: string;
    canonical_payload_utf8: string;
    expected_hmac_sha256: string;
    expected_manifest_file_sha256: string;
  };

  const manifest = JSON.parse(raw.toString("utf-8")) as Manifest;
  const secretKey = Buffer.from(expected.secret_key_utf8, "utf-8");

  assert.equal(sha256Bytes(raw), expected.expected_manifest_file_sha256);
  assert.equal(canonicalManifestPayload(manifest).toString("utf-8"), expected.canonical_payload_utf8);
  assert.equal(computeManifestHmac(manifest, secretKey), expected.expected_hmac_sha256);
  assert.equal(verifyManifestHmac(manifest, secretKey), true);
});

test("spec fixture audit event hash chain and summary match Core Spec v1", () => {
  const eventsDir = path.join(FIXTURES_DIR, "events");
  const files = fs
    .readdirSync(eventsDir)
    .filter((f) => f.endsWith(".jsonl"))
    .sort();
  assert.equal(files.length, 3);

  const records = files.map(
    (name) => JSON.parse(fs.readFileSync(path.join(eventsDir, name), "utf-8")) as AuditRecord,
  );
  for (const rec of records) {
    assert.equal(verifyRecordSha256(rec), true);
  }

  assert.equal(records[0]!.prev_record_sha256, null);
  assert.equal(records[1]!.prev_record_sha256, records[0]!.record_sha256);
  assert.equal(records[2]!.prev_record_sha256, records[1]!.record_sha256);

  const summary = summarizeAudit(FIXTURES_DIR, { eventsDir });
  assert.equal(summary.total_events, 3);
  assert.equal(summary.total_runs, 1);
  assert.equal(summary.seal_events, 2);
  assert.equal(summary.tamper_attempts, 1);
  assert.equal(summary.last_run_certified_pass, true);
  assert.equal(summary.integrity_ok, true);
});
