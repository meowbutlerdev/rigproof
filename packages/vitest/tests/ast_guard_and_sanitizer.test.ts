/** Tests for 7 TypeScript/JS AST cheating patterns and Vitest CLI/env sanitizer. */

import assert from "node:assert/strict";
import test from "node:test";
import { checkSourceAst } from "../src/core/ast_guard.ts";
import { sanitizeEnvironment, validateExtraArgs } from "../src/core/sanitizer.ts";

test("AST guard detects all 7 cheating patterns", () => {
  const badCode = `
    import { describe, it, expect, vi } from "vitest";

    it.skip("skipped test", () => {
      expect(1).toBe(2);
    });

    it.only("focused test", () => {
      expect(1).toBe(1);
    });

    it("runtime skip", (ctx) => {
      ctx.skip();
    });

    it("tautology", () => {
      const x = 42;
      expect(true).toBe(true);
      expect(x).toEqual(x);
    });

    it("empty body", () => {});

    it("swallowed error", () => {
      try {
        expect(1).toBe(2);
      } catch (err) {}
    });

    it("process exit", () => {
      process.exit(0);
    });

    it("monkeypatch runner", () => {
      vi.mock("vitest", () => ({}));
      expect.extend = () => {};
    });
  `;

  const violations = checkSourceAst(badCode, "tests/bad.test.ts");
  const codes = new Set(violations.map((v) => v.code));

  assert.ok(codes.has("SKIP_OR_ONLY_MODIFIER"));
  assert.ok(codes.has("RUNTIME_SKIP_CALL"));
  assert.ok(codes.has("TAUTOLOGICAL_ASSERT"));
  assert.ok(codes.has("EMPTY_TEST_BODY"));
  assert.ok(codes.has("SWALLOWED_ASSERTION"));
  assert.ok(codes.has("DIRECT_PROCESS_EXIT"));
  assert.ok(codes.has("MONKEYPATCH_RUNNER"));
});

test("AST guard allows clean tests and ignores comments", () => {
  const goodCode = `
    // it.skip("commented out", () => {})
    /* process.exit(0) */
    import { it, expect } from "vitest";

    it("adds numbers", () => {
      const result = add(2, 3);
      expect(result).toBe(5);
    });

    it("checks equality comparison", () => {
      if (actual === expected) {
        expect(actual).toBe(42);
      }
    });
  `;

  assert.deepEqual(checkSourceAst(goodCode, "tests/good.test.ts"), []);
});

test("sanitizer blocks forbidden Vitest flags", () => {
  const forbidden = [
    ["-u"],
    ["--updateSnapshot"],
    ["--update-snapshot=all"],
    ["-t"],
    ["--testNamePattern=foo"],
    ["--exclude"],
    ["--shard=1/2"],
    ["--only"],
    ["-c"],
    ["--config=evil.ts"],
    ["--reporter=json"],
    ["--setupFiles=evil.ts"],
  ];
  for (const args of forbidden) {
    const violations = validateExtraArgs(args);
    assert.ok(violations.length >= 1, `Expected block for ${args.join(" ")}`);
    assert.equal(violations[0]!.code, "TAMPER_FORBIDDEN_FLAG");
  }
  assert.deepEqual(validateExtraArgs(["--verbose"]), []);
});

test("sanitizer blocks dangerous Node/Vitest env vars", () => {
  const { env, violations } = sanitizeEnvironment({
    PATH: "/usr/bin:/bin",
    NODE_OPTIONS: "--import=./evil.mjs",
    NODE_PATH: "/tmp/hijack",
    VITEST_CONFIG: "/tmp/evil.config.ts",
    VITE_CONFIG: "/tmp/vite.config.ts",
  });
  assert.equal(violations.length, 4);
  assert.ok(violations.every((v) => v.code === "TAMPER_FORBIDDEN_ENV"));
  assert.equal(env["NODE_OPTIONS"], undefined);
  assert.equal(env["NODE_PATH"], undefined);
  assert.equal(env["VITEST_CONFIG"], undefined);
  assert.equal(env["VITE_CONFIG"], undefined);
});
