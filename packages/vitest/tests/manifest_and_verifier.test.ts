/** Tests for manifest sealing, HMAC signing, reseal locks, and untracked hook detection. */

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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rigproof_vt_"));
  fs.mkdirSync(path.join(root, "src"), { recursive: true });
  fs.mkdirSync(path.join(root, "tests", "__snapshots__"), { recursive: true });
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "sample" }, null, 2));
  fs.writeFileSync(
    path.join(root, "src", "calc.ts"),
    "export const add = (a: number, b: number) => a + b;\n",
  );
  fs.writeFileSync(
    path.join(root, "tests", "calc.test.ts"),
    'import { it, expect } from "vitest";\nit("adds", () => { expect(2 + 3).toBe(5); });\n',
  );
  fs.writeFileSync(
    path.join(root, "tests", "__snapshots__", "calc.snap"),
    "exports[`adds`] = `5`;\n",
  );
  return root;
}

test("manifest build, verify, 1-byte modification, and deletion", () => {
  const root = makeTempProject();
  try {
    const manifest = buildManifest(root, {
      expectedNodeids: ["tests/calc.test.ts::adds"],
    });
    const mPath = resolveManifestPath(root);
    saveManifest(manifest, mPath);

    const okRes = verifyWorkspace(root);
    assert.equal(okRes.result.ok, true);
    assert.equal(okRes.result.checked_files, 3);

    // 1-byte modification
    const testFile = path.join(root, "tests", "calc.test.ts");
    const orig = fs.readFileSync(testFile, "utf-8");
    fs.writeFileSync(testFile, orig.replace("5", "6"));
    const modRes = verifyWorkspace(root);
    assert.equal(modRes.result.ok, false);
    assert.ok(modRes.result.violations.some((v) => v.code === "TAMPER_FILE_MODIFIED"));

    // Deleted snapshot
    fs.unlinkSync(path.join(root, "tests", "__snapshots__", "calc.snap"));
    const delRes = verifyWorkspace(root);
    assert.ok(delRes.result.violations.some((v) => v.code === "TAMPER_FILE_DELETED"));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("HMAC signing rejects wrong key, missing key, and unsigned manifest", () => {
  const root = makeTempProject();
  try {
    const secret = Buffer.from("ci-key-2026", "utf-8");
    const manifest = buildManifest(root, {
      secretKey: secret,
      expectedNodeids: ["tests/calc.test.ts::adds"],
    });
    saveManifest(manifest, resolveManifestPath(root));

    assert.equal(verifyWorkspace(root, { env: { [SECRET_KEY_ENV]: "ci-key-2026" } }).result.ok, true);
    assert.ok(
      verifyWorkspace(root, { env: { [SECRET_KEY_ENV]: "wrong" } }).result.violations.some(
        (v) => v.code === "TAMPER_HMAC_INVALID",
      ),
    );
    assert.ok(
      verifyWorkspace(root, { env: {} }).result.violations.some(
        (v) => v.code === "TAMPER_HMAC_KEY_REQUIRED",
      ),
    );

    const unsigned = buildManifest(root, { expectedNodeids: ["tests/calc.test.ts::adds"] });
    saveManifest(unsigned, resolveManifestPath(root));
    assert.ok(
      verifyWorkspace(root, { env: { [SECRET_KEY_ENV]: "ci-key-2026" } }).result.violations.some(
        (v) => v.code === "TAMPER_HMAC_MISSING",
      ),
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("detects untracked vitest config and blocks reseal in agent mode, external, and chmod 444", () => {
  const root = makeTempProject();
  const extDir = fs.mkdtempSync(path.join(os.tmpdir(), "rigproof_ext_"));
  try {
    const mPath = resolveManifestPath(root);
    saveManifest(
      buildManifest(root, { expectedNodeids: ["tests/calc.test.ts::adds"] }),
      mPath,
    );

    // Untracked hook file
    fs.writeFileSync(path.join(root, "vitest.setup.ts"), "// hijack\n");
    const hookRes = verifyWorkspace(root);
    assert.equal(hookRes.result.ok, false);
    assert.ok(
      hookRes.result.violations.some(
        (v) => v.code === "TAMPER_UNTRACKED_HOOK" && v.path === "vitest.setup.ts",
      ),
    );

    // Agent mode reseal blocked
    assert.throws(
      () => checkResealAllowed(root, mPath, { [AGENT_MODE_ENV]: "1" }),
      ResealForbiddenError,
    );

    // External path blocked
    assert.throws(
      () => checkResealAllowed(root, path.join(extDir, "manifest.json"), {}),
      ResealForbiddenError,
    );

    // Read-only (chmod 444) manifest blocked
    fs.chmodSync(mPath, 0o444);
    assert.throws(() => checkResealAllowed(root, mPath, {}), ResealForbiddenError);
    fs.chmodSync(mPath, 0o644);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(extDir, { recursive: true, force: true });
  }
});

test("blocks symlink pointing outside workspace even if content matches", () => {
  const root = makeTempProject();
  const extDir = fs.mkdtempSync(path.join(os.tmpdir(), "rigproof_vt_sym_"));
  try {
    const manifest = buildManifest(root, { expectedNodeids: ["tests/calc.test.ts::adds"] });
    saveManifest(manifest, resolveManifestPath(root));

    const testFile = path.join(root, "tests", "calc.test.ts");
    const outsideFile = path.join(extDir, "calc.test.ts");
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
