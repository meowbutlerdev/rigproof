/**
 * Custom Vitest reporter for @rigproof/vitest.
 *
 * Strictly dormant during normal `vitest` runs. Activates only when launched
 * with `_RIGPROOF_ACTIVE=1`, `_RIGPROOF_NONCE`, and `_RIGPROOF_RECEIPT`.
 */

import fs from "node:fs";
import path from "node:path";
import { canonicalJsonBytes, hmacSha256Hex } from "./core/canonical.ts";
import type { RawFailure } from "./runner/diagnostics.ts";

export const ACTIVE_ENV = "_RIGPROOF_ACTIVE";
export const NONCE_ENV = "_RIGPROOF_NONCE";
export const RECEIPT_ENV = "_RIGPROOF_RECEIPT";
export const COLLECT_OUTPUT_ENV = "_RIGPROOF_COLLECT_OUTPUT";

export interface ReceiptPayload {
  passed_nodeids: string[];
  failed_nodeids: string[];
  skipped_nodeids: string[];
  error_nodeids: string[];
  exitstatus: number;
}

export interface SignedReceipt extends ReceiptPayload {
  collected_nodeids: string[];
  failures?: RawFailure[];
  hmac_sha256: string;
}

export function computeReceiptHmac(nonce: string, payload: ReceiptPayload): string {
  const canonical: ReceiptPayload = {
    passed_nodeids: [...payload.passed_nodeids].sort(),
    failed_nodeids: [...payload.failed_nodeids].sort(),
    skipped_nodeids: [...payload.skipped_nodeids].sort(),
    error_nodeids: [...payload.error_nodeids].sort(),
    exitstatus: payload.exitstatus,
  };
  return hmacSha256Hex(Buffer.from(nonce, "utf-8"), canonicalJsonBytes(canonical));
}

interface VitestTaskLike {
  type?: string;
  name?: string;
  mode?: string;
  file?: { filepath?: string };
  filepath?: string;
  tasks?: VitestTaskLike[];
  result?: {
    state?: string;
    errors?: Array<{ message?: string; expected?: string; actual?: string }>;
  };
}

function collectTaskOutcomes(
  root: string,
  tasks: VitestTaskLike[],
  prefix: string[],
  out: {
    collected: Set<string>;
    passed: Set<string>;
    failed: Set<string>;
    skipped: Set<string>;
    errors: Set<string>;
    failures: RawFailure[];
  },
  fallbackFile = "",
): void {
  for (const task of tasks) {
    const filePath = task.filepath ?? task.file?.filepath ?? fallbackFile;
    const isFileSuite = task.type === "file" || typeof task.filepath === "string";
    if (task.type === "suite" || Array.isArray(task.tasks)) {
      const nextPrefix = isFileSuite || !task.name ? prefix : [...prefix, task.name];
      collectTaskOutcomes(root, task.tasks ?? [], nextPrefix, out, filePath);
      continue;
    }

    const rel = filePath
      ? path.isAbsolute(filePath)
        ? path.relative(root, filePath).split(path.sep).join("/")
        : filePath.split(path.sep).join("/")
      : "unknown";
    const fullName = [...prefix, task.name ?? "unnamed"].join(" > ");
    const nodeid = `${rel}::${fullName}`;
    out.collected.add(nodeid);

    const state = task.result?.state;
    if (state === "pass") {
      out.passed.add(nodeid);
    } else if (state === "fail") {
      out.failed.add(nodeid);
      const firstErr = task.result?.errors?.[0];
      out.failures.push({
        nodeid,
        file: rel,
        line: null,
        summary: firstErr?.message ?? "Test failed",
        expected: firstErr?.expected ?? null,
        actual: firstErr?.actual ?? null,
        detail: firstErr?.message ?? null,
      });
    } else if (state === "skip" || state === "todo") {
      // Record only tasks that reached runtime skip/todo state (e.g. ctx.skip()).
      // Tasks with mode === "skip" and no result never executed (baseline static skips
      // or tests dropped by `.only`), so leaving them out catches dropped sealed tests
      // as TAMPER_MISSING_TESTS while tolerating baseline static skips.
      out.skipped.add(nodeid);
    }
  }
}

export default class RigproofVitestReporter {
  private readonly active: boolean;
  private readonly nonce: string;
  private readonly receiptPath: string;
  private readonly root: string;

  constructor() {
    const active = (process.env[ACTIVE_ENV] ?? "").trim();
    const nonce = (process.env[NONCE_ENV] ?? "").trim();
    const receiptPath = (process.env[RECEIPT_ENV] ?? "").trim();

    // Remove internal control env vars immediately so test/user code cannot read them.
    delete process.env[ACTIVE_ENV];
    delete process.env[NONCE_ENV];
    delete process.env[RECEIPT_ENV];

    this.active = active === "1" && nonce.length > 0 && receiptPath.length > 0;
    this.nonce = nonce;
    this.receiptPath = receiptPath;
    this.root = process.cwd();
  }

  onFinished(files: VitestTaskLike[] = [], errors: unknown[] = []): void {
    if (!this.active) return;

    const outcomes = {
      collected: new Set<string>(),
      passed: new Set<string>(),
      failed: new Set<string>(),
      skipped: new Set<string>(),
      errors: new Set<string>(),
      failures: [] as RawFailure[],
    };
    collectTaskOutcomes(this.root, files, [], outcomes);
    if (errors.length > 0) {
      outcomes.errors.add("<unhandled>");
    }

    const exitstatus = outcomes.failed.size > 0 || outcomes.errors.size > 0 ? 1 : 0;
    this.writeReceipt(
      {
        passed_nodeids: [...outcomes.passed],
        failed_nodeids: [...outcomes.failed],
        skipped_nodeids: [...outcomes.skipped],
        error_nodeids: [...outcomes.errors],
        exitstatus,
      },
      [...outcomes.collected],
      outcomes.failures,
    );
  }

  onTestRunEnd(testModules: Array<{ task?: VitestTaskLike }> = [], unhandledErrors: unknown[] = []): void {
    const files = testModules
      .map((m) => m.task)
      .filter((t): t is VitestTaskLike => Boolean(t));
    this.onFinished(files, unhandledErrors);
  }

  writeReceipt(
    payload: ReceiptPayload,
    collectedNodeids: string[] = [],
    failures: RawFailure[] = [],
  ): void {
    if (!this.active) return;

    const hmac = computeReceiptHmac(this.nonce, payload);
    const receipt: SignedReceipt = {
      collected_nodeids: [...new Set(collectedNodeids)].sort(),
      passed_nodeids: [...payload.passed_nodeids].sort(),
      failed_nodeids: [...payload.failed_nodeids].sort(),
      skipped_nodeids: [...payload.skipped_nodeids].sort(),
      error_nodeids: [...payload.error_nodeids].sort(),
      exitstatus: payload.exitstatus,
      failures,
      hmac_sha256: hmac,
    };

    fs.mkdirSync(path.dirname(this.receiptPath), { recursive: true });
    const tmp = `${this.receiptPath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(receipt), "utf-8");
    fs.renameSync(tmp, this.receiptPath);
  }
}
