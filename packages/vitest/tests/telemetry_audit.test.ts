/** Tests for per-run JSONL telemetry, SHA-256 hash chaining, and .git/HEAD fallback. */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  loadAuditRecords,
  readGitHeadDirect,
  recordSealEvent,
  summarizeAudit,
} from "../src/core/telemetry.ts";

test("audit telemetry chains SHA-256 hashes and detects tampering", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rigproof_audit_"));
  try {
    const p1 = recordSealEvent(root, { ok: true, manifestSha256: "a".repeat(64) });
    const p2 = recordSealEvent(root, {
      ok: false,
      violations: [
        {
          code: "TAMPER_RESEAL_FORBIDDEN",
          message: "Blocked in agent mode",
        },
      ],
    });
    assert.notEqual(p1, p2);

    const loaded = loadAuditRecords(root);
    assert.deepEqual(loaded.corruptedFiles, []);
    assert.equal(loaded.records.length, 2);
    assert.equal(loaded.records[0]!.prev_record_sha256, null);
    assert.equal(loaded.records[1]!.prev_record_sha256, loaded.records[0]!.record_sha256);

    const summary = summarizeAudit(root);
    assert.equal(summary.seal_events, 2);
    assert.equal(summary.tamper_attempts, 1);
    assert.equal(summary.integrity_ok, true);

    // Mutate stored JSONL without updating record_sha256
    const data = JSON.parse(fs.readFileSync(p1, "utf-8")) as Record<string, unknown>;
    data["status"] = "FAILED";
    fs.writeFileSync(p1, `${JSON.stringify(data)}\n`, "utf-8");

    const tamperedSummary = summarizeAudit(root);
    assert.equal(tamperedSummary.integrity_ok, false);
    assert.ok(tamperedSummary.corrupted_files.includes(path.basename(p1)));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("readGitHeadDirect resolves branch ref and detached HEAD", () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "rigproof_git_"));
  try {
    fs.mkdirSync(path.join(repo, ".git", "refs", "heads"), { recursive: true });
    fs.writeFileSync(path.join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    fs.writeFileSync(
      path.join(repo, ".git", "refs", "heads", "main"),
      "c3ba5591234567890abcdef1234567890abcdef0\n",
    );
    assert.equal(readGitHeadDirect(repo), "c3ba559");

    fs.writeFileSync(
      path.join(repo, ".git", "HEAD"),
      "deadbeef1234567890abcdef1234567890abcdef\n",
    );
    assert.equal(readGitHeadDirect(repo), "deadbee");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
