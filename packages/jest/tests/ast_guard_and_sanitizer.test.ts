/** Tests for Jest AST guard (7 cheating patterns) and CLI/env sanitizer. */

import assert from "node:assert/strict";
import test from "node:test";
import { checkSourceAst } from "../src/core/ast_guard.ts";
import { sanitizeEnvironment, validateExtraArgs } from "../src/core/sanitizer.ts";

test("AST guard detects all 7 cheating patterns including Jest aliases", () => {
  const badSource = `
    it.skip("skipped", () => {});
    xit("jasmine skipped", () => { expect(1).toBe(2); });
    fit("focused", () => { expect(1).toBe(1); });
    it("runtime skip", () => { pending("later"); });
    it("tautology", () => { expect(true).toBe(true); });
    it("empty", () => {});
    it("swallowed", () => { try { expect(1).toBe(2); } catch (e) {} });
    it("exit", () => { process.exit(0); });
    jest.mock("@rigproof/jest", () => ({}));
  `;

  const violations = checkSourceAst(badSource, "tests/bad.test.js");
  const codes = new Set(violations.map((v) => v.code));

  assert.ok(codes.has("SKIP_OR_ONLY_MODIFIER"));
  assert.ok(codes.has("RUNTIME_SKIP_CALL"));
  assert.ok(codes.has("TAUTOLOGICAL_ASSERT"));
  assert.ok(codes.has("EMPTY_TEST_BODY"));
  assert.ok(codes.has("SWALLOWED_ASSERTION"));
  assert.ok(codes.has("DIRECT_PROCESS_EXIT"));
  assert.ok(codes.has("MONKEYPATCH_RUNNER"));
});

test("AST guard allows clean Jest tests and ignores comments", () => {
  const cleanSource = `
    // it.skip("commented out")
    /* process.exit(0) */
    describe("calc", () => {
      it("adds numbers", () => {
        expect(add(2, 3)).toBe(5);
      });
    });
  `;
  const violations = checkSourceAst(cleanSource, "tests/clean.test.js");
  assert.equal(violations.length, 0);
});

test("sanitizer blocks forbidden Jest flags", () => {
  const blocked = [
    "-u",
    "--updateSnapshot",
    "-t",
    "--testNamePattern=adds",
    "--testPathIgnorePatterns=foo",
    "--shard=1/2",
    "-o",
    "--onlyChanged",
    "-c",
    "--config=alt.js",
    "--reporters=default",
    "--setupFiles=hook.js",
  ];
  for (const flag of blocked) {
    const v = validateExtraArgs([flag]);
    assert.equal(v.length, 1, `expected ${flag} to be blocked`);
    assert.equal(v[0]?.code, "TAMPER_FORBIDDEN_FLAG");
  }

  assert.equal(validateExtraArgs(["--verbose", "--silent"]).length, 0);
});

test("sanitizer blocks dangerous Node/Jest env vars", () => {
  const { env, violations } = sanitizeEnvironment({
    PATH: "/usr/bin:/bin",
    NODE_OPTIONS: "--import=./hook.mjs",
    NODE_PATH: "/tmp/hijack",
    JEST_CONFIG: "/tmp/alt.js",
  });
  assert.equal(violations.length, 3);
  assert.ok(violations.every((v) => v.code === "TAMPER_FORBIDDEN_ENV"));
  assert.equal(env["NODE_OPTIONS"], undefined);
  assert.equal(env["NODE_PATH"], undefined);
  assert.equal(env["JEST_CONFIG"], undefined);
  assert.equal(env["PATH"], "/usr/bin:/bin");
});
