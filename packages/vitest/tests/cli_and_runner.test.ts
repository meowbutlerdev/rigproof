/** End-to-end CLI and runner tests (no mocks) covering all 6 subcommands and exit code 10. */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  EXIT_CONTRACT_FAILURE,
  EXIT_OK,
  EXIT_TAMPER_DETECTED,
  EXIT_USAGE_ERROR,
} from "../src/index.ts";
import { buildManifest, resolveManifestPath, saveManifest } from "../src/core/manifest.ts";
import { executeSealedRun } from "../src/runner/executor.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_MAIN = path.resolve(__dirname, "../src/cli/main.ts");
const REPORTER_PATH = path.resolve(__dirname, "../src/reporter.ts");

function runCli(cwd: string, args: string[], extraEnv: Record<string, string> = {}) {
  return spawnSync(process.execPath, [CLI_MAIN, ...args], {
    cwd,
    env: { PATH: process.env["PATH"] ?? "/usr/bin:/bin", ...extraEnv },
    encoding: "utf-8",
  });
}

function makeFakeVitestProject(): { root: string; vitestBin: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rigproof_e2e_"));
  fs.mkdirSync(path.join(root, "tests", "__snapshots__"), { recursive: true });
  fs.mkdirSync(path.join(root, "node_modules", ".bin"), { recursive: true });

  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "e2e-proj" }, null, 2));
  fs.writeFileSync(
    path.join(root, "tests", "calc.test.ts"),
    'import { it, expect } from "vitest";\nit("adds", () => { expect(2 + 3).toBe(5); });\n',
  );
  fs.writeFileSync(
    path.join(root, "tests", "__snapshots__", "out.snap"),
    "exports[`adds`] = `5`;\n",
  );

  // Minimal executable node script behaving like vitest CLI for `list --json` and `run --reporter=...`
  const vitestBin = path.join(root, "node_modules", ".bin", "vitest");
  const script = `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);
const mode = process.env.FAKE_VITEST_MODE ?? "pass";

if (args[0] === "list" && args.includes("--json")) {
  process.stdout.write(JSON.stringify([
    { file: path.join(process.cwd(), "tests/calc.test.ts"), name: "adds", mode: "run" },
    { file: path.join(process.cwd(), "tests/calc.test.ts"), name: "tax", mode: "run" },
  ]));
  process.exit(0);
}

const repArg = args.find((a) => a.startsWith("--reporter="));
const reporterModule = repArg ? await import(repArg.slice("--reporter=".length)) : null;
const reporter = reporterModule ? new reporterModule.default() : null;

if (mode === "premature_exit") {
  process.exit(0);
}
if (mode === "mutate_snapshot") {
  fs.writeFileSync(path.join(process.cwd(), "tests/__snapshots__/out.snap"), "HACKED\\n");
}
if (mode === "skip") {
  reporter?.writeReceipt({
    passed_nodeids: ["tests/calc.test.ts::adds"],
    failed_nodeids: [],
    skipped_nodeids: ["tests/calc.test.ts::tax"],
    error_nodeids: [],
    exitstatus: 0,
  });
  process.exit(0);
}
if (mode === "missing") {
  reporter?.writeReceipt({
    passed_nodeids: ["tests/calc.test.ts::adds"],
    failed_nodeids: [],
    skipped_nodeids: [],
    error_nodeids: [],
    exitstatus: 0,
  });
  process.exit(0);
}
if (mode === "fail") {
  reporter?.writeReceipt({
    passed_nodeids: ["tests/calc.test.ts::adds"],
    failed_nodeids: ["tests/calc.test.ts::tax"],
    skipped_nodeids: [],
    error_nodeids: [],
    exitstatus: 1,
  }, [], [{ nodeid: "tests/calc.test.ts::tax", summary: "expected 10, got 0" }]);
  process.exit(1);
}

reporter?.writeReceipt({
  passed_nodeids: ["tests/calc.test.ts::adds", "tests/calc.test.ts::tax"],
  failed_nodeids: [],
  skipped_nodeids: [],
  error_nodeids: [],
  exitstatus: 0,
});
process.exit(0);
`;
  fs.writeFileSync(vitestBin, script, "utf-8");
  fs.chmodSync(vitestBin, 0o755);
  return { root, vitestBin };
}

test("CLI lifecycle: init, verify missing(2), seal(0), verify(0), ast-check, audit", () => {
  const { root } = makeFakeVitestProject();
  try {
    assert.equal(runCli(root, ["init", "--json"]).status, EXIT_OK);
    assert.equal(runCli(root, ["verify", "--json"]).status, EXIT_USAGE_ERROR);

    const pSeal = runCli(root, ["seal", "--json"]);
    assert.equal(pSeal.status, EXIT_OK);
    const sealData = JSON.parse(pSeal.stdout) as { expected_test_count: number; ok: boolean };
    assert.equal(sealData.ok, true);
    assert.equal(sealData.expected_test_count, 2);

    assert.equal(runCli(root, ["verify", "--json"]).status, EXIT_OK);
    assert.equal(runCli(root, ["ast-check", "--json"]).status, EXIT_OK);

    // Blocked reseal in RIGPROOF_AGENT_MODE=1 -> exit 10
    const pBlocked = runCli(root, ["seal", "--json"], { RIGPROOF_AGENT_MODE: "1" });
    assert.equal(pBlocked.status, EXIT_TAMPER_DETECTED);

    const pAudit = runCli(root, ["audit", "--json"]);
    assert.equal(pAudit.status, EXIT_OK);
    const audit = JSON.parse(pAudit.stdout) as { seal_events: number; tamper_attempts: number };
    assert.equal(audit.seal_events, 2);
    assert.equal(audit.tamper_attempts, 1);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("runner enforces nonce receipt, runtime mutation, skip, missing tests, and contract failure", () => {
  const { root, vitestBin } = makeFakeVitestProject();
  try {
    saveManifest(
      buildManifest(root, {
        expectedNodeids: ["tests/calc.test.ts::adds", "tests/calc.test.ts::tax"],
      }),
      resolveManifestPath(root),
    );

    const passReport = executeSealedRun(root, {
      runnerBin: vitestBin,
      reporterPath: REPORTER_PATH,
      env: { PATH: process.env["PATH"] ?? "/usr/bin:/bin", FAKE_VITEST_MODE: "pass" },
    });
    assert.equal(passReport.exit_code, EXIT_OK);
    assert.equal(passReport.certified_pass, true);

    const failReport = executeSealedRun(root, {
      runnerBin: vitestBin,
      reporterPath: REPORTER_PATH,
      env: { PATH: process.env["PATH"] ?? "/usr/bin:/bin", FAKE_VITEST_MODE: "fail" },
    });
    assert.equal(failReport.exit_code, EXIT_CONTRACT_FAILURE);
    assert.equal(failReport.diagnostics[0]?.contract.category, "CONTRACT_FAILURE");

    const exitReport = executeSealedRun(root, {
      runnerBin: vitestBin,
      reporterPath: REPORTER_PATH,
      env: { PATH: process.env["PATH"] ?? "/usr/bin:/bin", FAKE_VITEST_MODE: "premature_exit" },
    });
    assert.equal(exitReport.exit_code, EXIT_TAMPER_DETECTED);
    assert.ok(exitReport.tamper_violations.some((v) => v.code === "TAMPER_PREMATURE_EXIT"));

    const skipReport = executeSealedRun(root, {
      runnerBin: vitestBin,
      reporterPath: REPORTER_PATH,
      env: { PATH: process.env["PATH"] ?? "/usr/bin:/bin", FAKE_VITEST_MODE: "skip" },
    });
    assert.equal(skipReport.exit_code, EXIT_TAMPER_DETECTED);
    assert.ok(skipReport.tamper_violations.some((v) => v.code === "TAMPER_UNEXPECTED_SKIP"));

    const missingReport = executeSealedRun(root, {
      runnerBin: vitestBin,
      reporterPath: REPORTER_PATH,
      env: { PATH: process.env["PATH"] ?? "/usr/bin:/bin", FAKE_VITEST_MODE: "missing" },
    });
    assert.equal(missingReport.exit_code, EXIT_TAMPER_DETECTED);
    assert.ok(missingReport.tamper_violations.some((v) => v.code === "TAMPER_MISSING_TESTS"));

    const mutReport = executeSealedRun(root, {
      runnerBin: vitestBin,
      reporterPath: REPORTER_PATH,
      env: { PATH: process.env["PATH"] ?? "/usr/bin:/bin", FAKE_VITEST_MODE: "mutate_snapshot" },
    });
    assert.equal(mutReport.exit_code, EXIT_TAMPER_DETECTED);
    assert.ok(mutReport.tamper_violations.some((v) => v.code === "TAMPER_RUNTIME_MUTATION"));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
