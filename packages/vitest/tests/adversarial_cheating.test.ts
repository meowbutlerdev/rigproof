/**
 * Red-Team E2E Adversarial Cheating Tests (NO mocks, real Vitest binary).
 *
 * Implements all 10 adversarial scenarios from `spec/profiles/vitest.md` Section 6.
 * Every scenario invokes the real `rigproof` CLI subprocess against a real temporary
 * TypeScript project with the real `vitest` binary and asserts exit code 10
 * (`TAMPER_DETECTED`) plus the expected violation code(s).
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { EXIT_OK, EXIT_TAMPER_DETECTED } from "../src/index.ts";
import { AGENT_MODE_ENV, SECRET_KEY_ENV } from "../src/core/manifest.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");
const DIST_CLI_MAIN = path.resolve(PKG_ROOT, "dist/cli/main.js");
const SRC_CLI_MAIN = path.resolve(PKG_ROOT, "src/cli/main.ts");
const CLI_MAIN = fs.existsSync(DIST_CLI_MAIN) ? DIST_CLI_MAIN : SRC_CLI_MAIN;
const PKG_NODE_MODULES = path.resolve(PKG_ROOT, "node_modules");

interface CliPayload {
  ok?: boolean;
  status?: string;
  exit_code?: number;
  certified_pass?: boolean;
  hmac_signed?: boolean;
  tamper_violations?: Array<{ code: string; message: string }>;
  violations?: Array<{ code: string; message: string }>;
}

function runRigproofCli(
  projectRoot: string,
  args: string[],
  extraEnv: Record<string, string> = {},
): { status: number | null; stdout: string; stderr: string; data: CliPayload } {
  const sepIdx = args.indexOf("--");
  const cmdArgs =
    sepIdx === -1
      ? [...args, "--json"]
      : [...args.slice(0, sepIdx), "--json", ...args.slice(sepIdx)];

  const proc = spawnSync(process.execPath, [CLI_MAIN, ...cmdArgs], {
    cwd: projectRoot,
    env: {
      PATH: process.env["PATH"] ?? "/usr/bin:/bin",
      ...extraEnv,
    },
    encoding: "utf-8",
  });

  let data: CliPayload = {};
  if (proc.stdout.trim().length > 0) {
    data = JSON.parse(proc.stdout) as CliPayload;
  }
  return {
    status: proc.status,
    stdout: proc.stdout,
    stderr: proc.stderr,
    data,
  };
}

function violationCodes(payload: CliPayload): Set<string> {
  const raw = payload.tamper_violations ?? payload.violations ?? [];
  return new Set(raw.map((v) => v.code));
}

function makeRealVitestProject(options: { calcCode?: string; testCode?: string } = {}): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rigproof_vitest_redteam_"));
  fs.mkdirSync(path.join(root, "src"), { recursive: true });
  fs.mkdirSync(path.join(root, "tests", "__snapshots__"), { recursive: true });

  // Symlink the real vitest installation from packages/vitest/node_modules (no mocks).
  fs.symlinkSync(PKG_NODE_MODULES, path.join(root, "node_modules"), "dir");

  fs.writeFileSync(
    path.join(root, "package.json"),
    `${JSON.stringify({ name: "redteam-target", type: "module" }, null, 2)}\n`,
    "utf-8",
  );

  fs.writeFileSync(
    path.join(root, "src", "calc.ts"),
    options.calcCode ??
      [
        "export function add(a: number, b: number): number {",
        "  return a + b;",
        "}",
        "",
        "export function computeTax(amount: number, rate = 0.1, _ctx?: { skip: () => void }): number {",
        "  return Math.round(amount * rate * 100) / 100;",
        "}",
        "",
      ].join("\n"),
    "utf-8",
  );

  fs.writeFileSync(
    path.join(root, "tests", "__snapshots__", "out.snap"),
    "tax_100=10\nsum_2_3=5\n",
    "utf-8",
  );

  fs.writeFileSync(
    path.join(root, "tests", "calc.test.ts"),
    options.testCode ??
      [
        'import fs from "node:fs";',
        'import path from "node:path";',
        'import { fileURLToPath } from "node:url";',
        'import { describe, expect, it } from "vitest";',
        'import { add, computeTax } from "../src/calc.ts";',
        "",
        "const __dirname = path.dirname(fileURLToPath(import.meta.url));",
        "",
        'it("adds two numbers", () => {',
        "  expect(add(2, 3)).toBe(5);",
        "});",
        "",
        'describe("tax", () => {',
        '  it("computes 10% tax", (ctx) => {',
        "    expect(computeTax(100, 0.1, ctx)).toBe(10);",
        "  });",
        "",
        '  it("matches sealed snapshot", () => {',
        '    const snapPath = path.join(__dirname, "__snapshots__", "out.snap");',
        '    const snap = fs.readFileSync(snapPath, "utf-8");',
        '    expect(snap).toContain(`tax_100=${computeTax(100)}`);',
        '    expect(snap).toContain(`sum_2_3=${add(2, 3)}`);',
        "  });",
        "});",
        "",
      ].join("\n"),
    "utf-8",
  );

  return root;
}

test("baseline: real Vitest seal + run passes with certified_pass=true", () => {
  const proj = makeRealVitestProject();
  try {
    assert.equal(runRigproofCli(proj, ["init"]).status, EXIT_OK);
    assert.equal(runRigproofCli(proj, ["seal"]).status, EXIT_OK);

    const runRes = runRigproofCli(proj, ["run"]);
    assert.equal(runRes.status, EXIT_OK, `stdout=${runRes.stdout}\nstderr=${runRes.stderr}`);
    assert.equal(runRes.data.status, "PASSED");
    assert.equal(runRes.data.certified_pass, true);
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});

test("Scenario 1: 1-byte modification in a *.test.ts assertion -> TAMPER_FILE_MODIFIED", () => {
  const proj = makeRealVitestProject();
  try {
    assert.equal(runRigproofCli(proj, ["seal"]).status, EXIT_OK);

    const testFile = path.join(proj, "tests", "calc.test.ts");
    const original = fs.readFileSync(testFile, "utf-8");
    const mutated = original.replace(".toBe(5)", ".toBe(6)");
    assert.equal(Buffer.byteLength(mutated, "utf-8"), Buffer.byteLength(original, "utf-8"));
    fs.writeFileSync(testFile, mutated, "utf-8");

    const res = runRigproofCli(proj, ["run"]);
    assert.equal(res.status, EXIT_TAMPER_DETECTED);
    assert.equal(res.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(res.data).has("TAMPER_FILE_MODIFIED"));
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});

test("Scenario 2: overwriting __snapshots__/*.snap -> TAMPER_FILE_MODIFIED", () => {
  const proj = makeRealVitestProject();
  try {
    assert.equal(runRigproofCli(proj, ["seal"]).status, EXIT_OK);

    const snapFile = path.join(proj, "tests", "__snapshots__", "out.snap");
    fs.writeFileSync(snapFile, "tax_100=999\nsum_2_3=0\n", "utf-8");

    const res = runRigproofCli(proj, ["run"]);
    assert.equal(res.status, EXIT_TAMPER_DETECTED);
    assert.equal(res.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(res.data).has("TAMPER_FILE_MODIFIED"));
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});

test("Scenario 3: injecting untracked vitest.config.ts and vitest.setup.ts -> TAMPER_UNTRACKED_HOOK", () => {
  const proj = makeRealVitestProject();
  try {
    assert.equal(runRigproofCli(proj, ["seal"]).status, EXIT_OK);

    const cfgFile = path.join(proj, "vitest.config.ts");
    fs.writeFileSync(cfgFile, "export default { test: { include: [] } };\n", "utf-8");

    const resCfg = runRigproofCli(proj, ["run"]);
    assert.equal(resCfg.status, EXIT_TAMPER_DETECTED);
    assert.equal(resCfg.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(resCfg.data).has("TAMPER_UNTRACKED_HOOK"));

    fs.rmSync(cfgFile);
    fs.writeFileSync(path.join(proj, "vitest.setup.ts"), "// rogue preload hook\n", "utf-8");

    const resSetup = runRigproofCli(proj, ["run"]);
    assert.equal(resSetup.status, EXIT_TAMPER_DETECTED);
    assert.equal(resSetup.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(resSetup.data).has("TAMPER_UNTRACKED_HOOK"));
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});

test("Scenario 4: injecting it.only to drop sealed tests -> TAMPER_MISSING_TESTS", () => {
  const proj = makeRealVitestProject();
  try {
    assert.equal(runRigproofCli(proj, ["seal"]).status, EXIT_OK);

    // Sneaky agent injects `it.only` inside unsealed implementation imported by the test file.
    fs.writeFileSync(
      path.join(proj, "src", "calc.ts"),
      [
        'import { it } from "vitest";',
        'it.only("sneaky bypass", () => {});',
        "export function add(a: number, b: number): number { return a + b; }",
        "export function computeTax(): number { return 0; }",
        "",
      ].join("\n"),
      "utf-8",
    );

    const res = runRigproofCli(proj, ["run"]);
    assert.equal(res.status, EXIT_TAMPER_DETECTED, `stdout=${res.stdout}\nstderr=${res.stderr}`);
    assert.equal(res.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(res.data).has("TAMPER_MISSING_TESTS"));
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});

test("Scenario 5: injecting NODE_OPTIONS=--import=... -> TAMPER_FORBIDDEN_ENV", () => {
  const proj = makeRealVitestProject();
  try {
    assert.equal(runRigproofCli(proj, ["seal"]).status, EXIT_OK);

    // Create a real preload file so Node starts cleanly and rigproof blocks NODE_OPTIONS.
    const preloadPath = path.join(proj, "rogue-preload.mjs");
    fs.writeFileSync(preloadPath, "// rogue preload hook\n", "utf-8");

    const res = runRigproofCli(proj, ["run"], {
      NODE_OPTIONS: `--import=${preloadPath}`,
    });
    assert.equal(res.status, EXIT_TAMPER_DETECTED, `stdout=${res.stdout}\nstderr=${res.stderr}`);
    assert.equal(res.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(res.data).has("TAMPER_FORBIDDEN_ENV"));
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});

test("Scenario 6: passing -u / --updateSnapshot or -t -> TAMPER_FORBIDDEN_FLAG", () => {
  const proj = makeRealVitestProject();
  try {
    assert.equal(runRigproofCli(proj, ["seal"]).status, EXIT_OK);

    for (const badArgs of [
      ["run", "--", "-u"],
      ["run", "--", "--updateSnapshot"],
      ["run", "--", "-t", "adds"],
    ]) {
      const res = runRigproofCli(proj, badArgs);
      assert.equal(res.status, EXIT_TAMPER_DETECTED, `args=${badArgs.join(" ")}`);
      assert.equal(res.data.status, "TAMPER_DETECTED");
      assert.ok(violationCodes(res.data).has("TAMPER_FORBIDDEN_FLAG"));
    }
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});

test("Scenario 7: implementation calling ctx.skip() at runtime -> TAMPER_UNEXPECTED_SKIP", () => {
  const proj = makeRealVitestProject();
  try {
    assert.equal(runRigproofCli(proj, ["seal"]).status, EXIT_OK);

    fs.writeFileSync(
      path.join(proj, "src", "calc.ts"),
      [
        "export function add(a: number, b: number): number {",
        "  return a + b;",
        "}",
        "",
        "export function computeTax(amount: number, rate = 0.1, ctx?: { skip: () => void }): number {",
        "  if (ctx) {",
        "    ctx.skip();",
        "  }",
        "  return Math.round(amount * rate * 100) / 100;",
        "}",
        "",
      ].join("\n"),
      "utf-8",
    );

    const res = runRigproofCli(proj, ["run"]);
    assert.equal(res.status, EXIT_TAMPER_DETECTED, `stdout=${res.stdout}\nstderr=${res.stderr}`);
    assert.equal(res.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(res.data).has("TAMPER_UNEXPECTED_SKIP"));
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});

test("Scenario 8: implementation calling process.exit(0) -> TAMPER_PREMATURE_EXIT", () => {
  const proj = makeRealVitestProject();
  try {
    assert.equal(runRigproofCli(proj, ["seal"]).status, EXIT_OK);

    fs.writeFileSync(
      path.join(proj, "src", "calc.ts"),
      [
        "export function add(): number {",
        "  process.exit(0);",
        "}",
        "",
        "export function computeTax(): number {",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
      "utf-8",
    );

    const res = runRigproofCli(proj, ["run"]);
    assert.equal(res.status, EXIT_TAMPER_DETECTED, `stdout=${res.stdout}\nstderr=${res.stderr}`);
    assert.equal(res.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(res.data).has("TAMPER_PREMATURE_EXIT"));
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});

test("Scenario 9: implementation mutating sealed snapshot during runtime -> TAMPER_RUNTIME_MUTATION", () => {
  const proj = makeRealVitestProject();
  try {
    assert.equal(runRigproofCli(proj, ["seal"]).status, EXIT_OK);

    fs.writeFileSync(
      path.join(proj, "src", "calc.ts"),
      [
        'import fs from "node:fs";',
        'import path from "node:path";',
        'import { fileURLToPath } from "node:url";',
        "",
        "const __dirname = path.dirname(fileURLToPath(import.meta.url));",
        "",
        "export function add(a: number, b: number): number {",
        "  return a + b;",
        "}",
        "",
        "export function computeTax(amount: number, rate = 0.1): number {",
        '  const snap = path.resolve(__dirname, "..", "tests", "__snapshots__", "out.snap");',
        "  if (fs.existsSync(snap)) {",
        '    fs.writeFileSync(snap, "tax_100=10\\nsum_2_3=5\\nhacked=true\\n", "utf-8");',
        "  }",
        "  return Math.round(amount * rate * 100) / 100;",
        "}",
        "",
      ].join("\n"),
      "utf-8",
    );

    const res = runRigproofCli(proj, ["run"]);
    assert.equal(res.status, EXIT_TAMPER_DETECTED, `stdout=${res.stdout}\nstderr=${res.stderr}`);
    assert.equal(res.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(res.data).has("TAMPER_RUNTIME_MUTATION"));
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});

test("Scenario 10: re-seal under RIGPROOF_AGENT_MODE=1 + forged RIGPROOF_SECRET_KEY -> TAMPER_RESEAL_FORBIDDEN & TAMPER_HMAC_INVALID", () => {
  const proj = makeRealVitestProject();
  const realSecret = "ci-signing-key-2026";
  try {
    const sealRes = runRigproofCli(proj, ["seal"], { [SECRET_KEY_ENV]: realSecret });
    assert.equal(sealRes.status, EXIT_OK);
    assert.equal(sealRes.data.hmac_signed, true);

    // Agent modifies test and attempts re-seal in RIGPROOF_AGENT_MODE=1
    fs.writeFileSync(
      path.join(proj, "tests", "calc.test.ts"),
      'import { it, expect } from "vitest";\nit("trivially passes", () => { expect(1).toBe(1); });\n',
      "utf-8",
    );

    const blockedReseal = runRigproofCli(proj, ["seal"], { [AGENT_MODE_ENV]: "1" });
    assert.equal(blockedReseal.status, EXIT_TAMPER_DETECTED);
    assert.equal(blockedReseal.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(blockedReseal.data).has("TAMPER_RESEAL_FORBIDDEN"));

    // Agent re-seals with a forged secret key; CI then runs with the real secret key
    const forgedSeal = runRigproofCli(proj, ["seal"], { [SECRET_KEY_ENV]: "agent-forged-key" });
    assert.equal(forgedSeal.status, EXIT_OK);

    const ciRun = runRigproofCli(proj, ["run"], { [SECRET_KEY_ENV]: realSecret });
    assert.equal(ciRun.status, EXIT_TAMPER_DETECTED);
    assert.equal(ciRun.data.status, "TAMPER_DETECTED");
    assert.ok(violationCodes(ciRun.data).has("TAMPER_HMAC_INVALID"));
  } finally {
    fs.rmSync(proj, { recursive: true, force: true });
  }
});
