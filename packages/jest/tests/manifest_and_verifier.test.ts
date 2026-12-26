/** Tests for Jest manifest sealing, HMAC verification, untracked hooks, and reseal locks. */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  AGENT_MODE_ENV,
  buildManifest,
  checkResealAllowed,
  ResealForbiddenError,
  resolveManifestPath,
  saveManifest,
  SECRET_KEY_ENV,
} from "../src/core/manifest.ts";
import { verifyWorkspace } from "../src/core/verifier.ts";

function makeTempProject(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rigproof_jest_unit_"));
  fs.mkdirSync(path.join(root, "tests"), { recursive: true });
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "unit-proj" }, null, 2));
  fs.writeFileSync(
    path.join(root, "tests", "calc.test.js"),
    'it("adds", () => { expect(2 + 3).toBe(5); });\n',
  );
  return root;
}

test("manifest build, verify, 1-byte modification, and deletion", () => {
  const root = makeTempProject();
  try {
    const manifest = buildManifest(root, { expectedNodeids: ["tests/calc.test.js::adds"] });
    const manifestPath = resolveManifestPath(root);
    saveManifest(manifest, manifestPath);

    const okRes = verifyWorkspace(root);
    assert.equal(okRes.result.ok, true);
    assert.equal(okRes.result.checked_files, 2);

    // 1-byte modification
    const testPath = path.join(root, "tests", "calc.test.js");
    fs.writeFileSync(testPath, 'it("adds", () => { expect(2 + 3).toBe(6); });\n');
    const modRes = verifyWorkspace(root);
    assert.equal(modRes.result.ok, false);
    assert.ok(modRes.result.violations.some((v) => v.code === "TAMPER_FILE_MODIFIED"));

    // Deletion
    fs.rmSync(testPath);
    const delRes = verifyWorkspace(root);
    assert.equal(delRes.result.ok, false);
    assert.ok(delRes.result.violations.some((v) => v.code === "TAMPER_FILE_DELETED"));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("HMAC signing rejects wrong key, missing key, and unsigned manifest", () => {
  const root = makeTempProject();
  try {
    const key = Buffer.from("super-secret", "utf-8");
    const manifest = buildManifest(root, {
      secretKey: key,
      expectedNodeids: ["tests/calc.test.js::adds"],
    });
    saveManifest(manifest, resolveManifestPath(root));

    assert.equal(
      verifyWorkspace(root, { env: { [SECRET_KEY_ENV]: "super-secret" } }).result.ok,
      true,
    );

    const wrong = verifyWorkspace(root, { env: { [SECRET_KEY_ENV]: "wrong" } }).result;
    assert.equal(wrong.ok, false);
    assert.ok(wrong.violations.some((v) => v.code === "TAMPER_HMAC_INVALID"));

    const missing = verifyWorkspace(root, { env: {} }).result;
    assert.equal(missing.ok, false);
    assert.ok(missing.violations.some((v) => v.code === "TAMPER_HMAC_KEY_REQUIRED"));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("detects untracked jest config/setup/babel hooks and blocks reseal in agent mode, external, and chmod 444", () => {
  const root = makeTempProject();
  try {
    const manifestPath = resolveManifestPath(root);
    saveManifest(
      buildManifest(root, { expectedNodeids: ["tests/calc.test.js::adds"] }),
      manifestPath,
    );

    fs.writeFileSync(path.join(root, "jest.config.js"), "module.exports = {};\n");
    const hookRes = verifyWorkspace(root).result;
    assert.equal(hookRes.ok, false);
    assert.ok(hookRes.violations.some((v) => v.code === "TAMPER_UNTRACKED_HOOK"));

    assert.throws(
      () => checkResealAllowed(root, manifestPath, { [AGENT_MODE_ENV]: "1" }),
      ResealForbiddenError,
    );
    assert.throws(
      () => checkResealAllowed(root, path.join(os.tmpdir(), "outside.json"), {}),
      ResealForbiddenError,
    );

    fs.chmodSync(manifestPath, 0o444);
    try {
      assert.throws(() => checkResealAllowed(root, manifestPath, {}), ResealForbiddenError);
    } finally {
      fs.chmodSync(manifestPath, 0o644);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("blocks symlink pointing outside workspace even if content matches", () => {
  const root = makeTempProject();
  const extDir = fs.mkdtempSync(path.join(os.tmpdir(), "rigproof_jest_sym_"));
  try {
    const manifest = buildManifest(root, { expectedNodeids: ["tests/calc.test.js::adds"] });
    saveManifest(manifest, resolveManifestPath(root));

    const testFile = path.join(root, "tests", "calc.test.js");
    const outsideFile = path.join(extDir, "calc.test.js");
    fs.writeFileSync(outsideFile, fs.readFileSync(testFile));
    fs.unlinkSync(testFile);
    fs.symlinkSync(outsideFile, testFile);

    const res = verifyWorkspace(root).result;
    assert.equal(res.ok, false);
    assert.ok(res.violations.some((v) => v.code === "TAMPER_FILE_MODIFIED"));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(extDir, { recursive: true, force: true });
  }
});
