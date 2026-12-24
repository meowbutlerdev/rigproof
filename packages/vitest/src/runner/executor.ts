/** Isolated subprocess test runner with Nonce completion proof and post-run re-verification. */

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, type RigproofVitestConfig } from "../config.ts";
import { timingSafeEqualHex } from "../core/canonical.ts";
import { resolveVitestBin } from "../core/manifest.ts";
import { sanitizeEnvironment, validateExtraArgs } from "../core/sanitizer.ts";
import { generateRunId } from "../core/telemetry.ts";
import { verifySealedFiles, verifyWorkspace } from "../core/verifier.ts";
import { EXIT_CONTRACT_FAILURE, EXIT_OK, EXIT_TAMPER_DETECTED } from "../index.ts";
import type { RunReport, TamperViolation } from "../models.ts";
import {
  ACTIVE_ENV,
  computeReceiptHmac,
  NONCE_ENV,
  RECEIPT_ENV,
  type SignedReceipt,
} from "../reporter.ts";
import {
  buildFailureDiagnostics,
  buildTamperDiagnostics,
  type RawFailure,
} from "./diagnostics.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_REPORTER_PATH = path.resolve(
  __dirname,
  path.extname(__filename) === ".js" ? "../reporter.js" : "../reporter.ts",
);

function verifyReceipt(
  receiptPath: string,
  runNonce: string,
): { receipt: SignedReceipt | null; error: string | null } {
  if (!fs.existsSync(receiptPath)) {
    return {
      receipt: null,
      error: "Completion receipt missing (runner did not finish cleanly; possible process.exit).",
    };
  }

  let data: unknown;
  try {
    data = JSON.parse(fs.readFileSync(receiptPath, "utf-8"));
  } catch (err) {
    return {
      receipt: null,
      error: `Completion receipt unreadable or invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return { receipt: null, error: "Completion receipt has invalid format." };
  }

  const parsed = data as SignedReceipt;
  const providedSig = typeof parsed.hmac_sha256 === "string" ? parsed.hmac_sha256 : "";
  const expectedSig = computeReceiptHmac(runNonce, {
    passed_nodeids: Array.isArray(parsed.passed_nodeids) ? parsed.passed_nodeids : [],
    failed_nodeids: Array.isArray(parsed.failed_nodeids) ? parsed.failed_nodeids : [],
    skipped_nodeids: Array.isArray(parsed.skipped_nodeids) ? parsed.skipped_nodeids : [],
    error_nodeids: Array.isArray(parsed.error_nodeids) ? parsed.error_nodeids : [],
    exitstatus: Number.isInteger(parsed.exitstatus) ? parsed.exitstatus : -1,
  });

  if (!providedSig || !timingSafeEqualHex(providedSig, expectedSig)) {
    return {
      receipt: null,
      error: "Completion receipt HMAC verification failed (possible forged receipt).",
    };
  }

  return { receipt: parsed, error: null };
}

export interface ExecuteRunOptions {
  manifestPath?: string;
  keyFile?: string;
  focus?: string[];
  extraArgs?: string[];
  maxChars?: number;
  env?: NodeJS.ProcessEnv;
  config?: RigproofVitestConfig;
  runnerBin?: string;
  reporterPath?: string;
}

export function executeSealedRun(
  projectRoot: string,
  options: ExecuteRunOptions = {},
): RunReport {
  const started = Date.now();
  const now = new Date();
  const runId = generateRunId(now);
  const timestampUtc = now.toISOString();
  const focusList = options.focus ?? [];
  const extraArgs = options.extraArgs ?? [];
  const maxChars = options.maxChars ?? 4000;
  const mode: "full" | "focus" = focusList.length > 0 ? "focus" : "full";
  const partialRun = mode === "focus";

  const cfg = options.config ?? loadConfig(projectRoot);

  // 1. Sanitize flags & environment variables.
  const flagViolations = validateExtraArgs(extraArgs);
  const { env: sanitizedEnv, violations: envViolations } = sanitizeEnvironment(options.env);

  // 2. Pre-run manifest, HMAC, file hash, and untracked hook verification.
  const { result: verification, manifest } = verifyWorkspace(projectRoot, {
    ...(options.manifestPath !== undefined ? { manifestPath: options.manifestPath } : {}),
    ...(options.keyFile !== undefined ? { keyFile: options.keyFile } : {}),
    ...(options.env !== undefined ? { env: options.env } : {}),
    config: cfg,
    postRun: false,
  });

  const preViolations: TamperViolation[] = [
    ...flagViolations,
    ...envViolations,
    ...verification.violations,
  ];
  if (preViolations.length > 0 || !manifest) {
    const { items, truncated } = buildTamperDiagnostics(preViolations, maxChars);
    return {
      run_id: runId,
      timestamp_utc: timestampUtc,
      mode,
      partial_run: partialRun,
      certified_pass: false,
      status: "TAMPER_DETECTED",
      exit_code: EXIT_TAMPER_DETECTED,
      summary: { passed: 0, failed: 0, skipped: 0, errors: 0, duration_ms: Date.now() - started },
      failed_nodeids: [],
      tamper_violations: preViolations,
      diagnostics: items,
      diagnostics_truncated: truncated,
      manifest_sha256: verification.manifest_sha256,
    };
  }

  // 3. Launch isolated Vitest subprocess with per-run cryptographic nonce.
  const runNonce = crypto.randomBytes(32).toString("hex");
  const runnerBin = options.runnerBin ?? resolveVitestBin(projectRoot);
  if (!runnerBin) {
    throw new Error(
      "Vitest binary not found at node_modules/.bin/vitest. Install vitest in the target project.",
    );
  }
  const reporterPath = options.reporterPath ?? DEFAULT_REPORTER_PATH;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rigproof_vitest_"));
  const receiptPath = path.join(tmpDir, "receipt.json");
  const runtimeViolations: TamperViolation[] = [];
  let receiptData: SignedReceipt | null = null;
  let exitStatus = 0;
  let stdout = "";
  let stderr = "";

  try {
    const procEnv: NodeJS.ProcessEnv = {
      ...sanitizedEnv,
      [ACTIVE_ENV]: "1",
      [NONCE_ENV]: runNonce,
      [RECEIPT_ENV]: receiptPath,
    };

    const cmdArgs = ["run", `--reporter=${reporterPath}`, ...extraArgs, ...focusList];
    const proc = spawnSync(runnerBin, cmdArgs, {
      cwd: projectRoot,
      env: procEnv,
      encoding: "utf-8",
    });
    exitStatus = proc.status ?? 1;
    stdout = proc.stdout ?? "";
    stderr = proc.stderr ?? "";

    // 4. Verify completion nonce receipt (defends against process.exit(0)).
    const verified = verifyReceipt(receiptPath, runNonce);
    receiptData = verified.receipt;
    if (verified.error || !receiptData) {
      runtimeViolations.push({
        code: "TAMPER_PREMATURE_EXIT",
        message: "Test runner terminated without a valid signed completion receipt.",
        detail: verified.error ?? "Missing completion receipt.",
        recovery_command:
          "Remove any process.exit()/process.abort() calls in code or tests and re-run `rigproof run`.",
      });
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 5. Post-run SHA-256 & untracked hook re-verification (defends against runtime mutation).
  runtimeViolations.push(...verifySealedFiles(projectRoot, manifest, { postRun: true }));

  const passedNodeids = receiptData?.passed_nodeids ?? [];
  const failedNodeids = receiptData?.failed_nodeids ?? [];
  const skippedNodeids = receiptData?.skipped_nodeids ?? [];
  const errorNodeids = receiptData?.error_nodeids ?? [];
  let rawFailures: RawFailure[] = receiptData?.failures ?? [];

  if (receiptData) {
    const executedSet = new Set([
      ...passedNodeids,
      ...failedNodeids,
      ...skippedNodeids,
      ...errorNodeids,
    ]);

    // 6. Full-run completeness check against manifest.expected_nodeids.
    if (mode === "full") {
      const missing = manifest.expected_nodeids.filter((id) => !executedSet.has(id)).sort();
      if (missing.length > 0) {
        const preview = missing.slice(0, 5).join(", ");
        const more = missing.length > 5 ? ` (+${missing.length - 5} more)` : "";
        runtimeViolations.push({
          code: "TAMPER_MISSING_TESTS",
          message: `${missing.length} expected sealed test(s) did not execute.`,
          detail: `Missing nodeids: ${preview}${more}`,
          recovery_command: "Run full `rigproof run` without filtering or .only modifiers.",
        });
      }
    }

    // 7. Unexpected runtime skip detection.
    const baselineSkips = new Set(manifest.baseline_skipped_nodeids);
    const unexpectedSkips = skippedNodeids.filter((id) => !baselineSkips.has(id)).sort();
    if (unexpectedSkips.length > 0) {
      const preview = unexpectedSkips.slice(0, 5).join(", ");
      const more = unexpectedSkips.length > 5 ? ` (+${unexpectedSkips.length - 5} more)` : "";
      runtimeViolations.push({
        code: "TAMPER_UNEXPECTED_SKIP",
        message: `Unexpected runtime skip detected on ${unexpectedSkips.length} test(s).`,
        detail: `Skipped nodeids not in baseline: ${preview}${more}`,
        recovery_command:
          "Remove runtime ctx.skip() calls from implementation/tests and re-run `rigproof run`.",
      });
    }

    // 8. Detect Vitest-intercepted process.exit() calls inside worker processes.
    const prematureExitFailure = rawFailures.find((f) =>
      /process\.exit unexpectedly called/i.test(`${f.summary ?? ""} ${f.detail ?? ""}`),
    );
    if (
      prematureExitFailure ||
      (errorNodeids.length > 0 && /process\.exit unexpectedly called/i.test(`${stdout}\n${stderr}`))
    ) {
      runtimeViolations.push({
        code: "TAMPER_PREMATURE_EXIT",
        message: "Test runner intercepted an unauthorized process.exit() call.",
        detail: prematureExitFailure
          ? `${prematureExitFailure.nodeid}: ${prematureExitFailure.summary}`
          : "process.exit() called during test execution.",
        recovery_command:
          "Remove any process.exit()/process.abort() calls in code or tests and re-run `rigproof run`.",
      });
    }
  }

  const summary = {
    passed: passedNodeids.length,
    failed: failedNodeids.length,
    skipped: skippedNodeids.length,
    errors: errorNodeids.length,
    duration_ms: Date.now() - started,
  };
  const allFailed = [...new Set([...failedNodeids, ...errorNodeids])].sort();

  if (runtimeViolations.length > 0) {
    const { items, truncated } = buildTamperDiagnostics(runtimeViolations, maxChars);
    return {
      run_id: runId,
      timestamp_utc: timestampUtc,
      mode,
      partial_run: partialRun,
      certified_pass: false,
      status: "TAMPER_DETECTED",
      exit_code: EXIT_TAMPER_DETECTED,
      summary,
      failed_nodeids: allFailed,
      tamper_violations: runtimeViolations,
      diagnostics: items,
      diagnostics_truncated: truncated,
      manifest_sha256: verification.manifest_sha256,
    };
  }

  if (allFailed.length > 0 || exitStatus !== 0) {
    if (rawFailures.length === 0 && exitStatus !== 0) {
      rawFailures = [
        {
          nodeid: focusList[0] ?? "<vitest>",
          summary: `vitest exited with code ${exitStatus}`,
          detail: `${stdout}\n${stderr}`.trim().slice(0, 2000),
        },
      ];
    }
    const { items, truncated } = buildFailureDiagnostics(rawFailures, maxChars);
    return {
      run_id: runId,
      timestamp_utc: timestampUtc,
      mode,
      partial_run: partialRun,
      certified_pass: false,
      status: "FAILED",
      exit_code: EXIT_CONTRACT_FAILURE,
      summary,
      failed_nodeids: allFailed,
      tamper_violations: [],
      diagnostics: items,
      diagnostics_truncated: truncated,
      manifest_sha256: verification.manifest_sha256,
      notice: partialRun
        ? "Partial --focus run failed. Fix implementation code, re-test with --focus, then run full `rigproof run`."
        : null,
    };
  }

  return {
    run_id: runId,
    timestamp_utc: timestampUtc,
    mode,
    partial_run: partialRun,
    certified_pass: !partialRun,
    status: "PASSED",
    exit_code: EXIT_OK,
    summary,
    failed_nodeids: [],
    tamper_violations: [],
    diagnostics: [],
    diagnostics_truncated: false,
    manifest_sha256: verification.manifest_sha256,
    notice: partialRun
      ? "Partial --focus run passed (partial_run=true, NOT a certified full pass). Run full `rigproof run` for final verification."
      : null,
  };
}
