/**
 * Custom Jest reporter for @rigproof/jest.
 *
 * Strictly dormant during normal `jest` runs. Activates only when launched
 * with `_RIGPROOF_ACTIVE=1`, `_RIGPROOF_NONCE`, and `_RIGPROOF_RECEIPT`.
 */

import fs from "node:fs";
import path from "node:path";
import { canonicalJsonBytes, hmacSha256Hex } from "./core/canonical.ts";
import type { RawFailure } from "./runner/diagnostics.ts";

export const ACTIVE_ENV = "_RIGPROOF_ACTIVE";
export const NONCE_ENV = "_RIGPROOF_NONCE";
export const RECEIPT_ENV = "_RIGPROOF_RECEIPT";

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

interface JestAssertionLike {
  ancestorTitles?: string[];
  title?: string;
  status?: string;
  failureMessages?: string[];
}

interface JestTestResultLike {
  testFilePath?: string;
  testExecError?: { message?: string } | null;
  testResults?: JestAssertionLike[];
}

interface JestAggregatedResultLike {
  success?: boolean;
  numRuntimeErrorTestSuites?: number;
  testResults?: JestTestResultLike[];
}

export default class RigproofJestReporter {
  private readonly active: boolean;
  private readonly nonce: string;
  private readonly receiptPath: string;
  private readonly root: string;

  constructor(_globalConfig?: unknown, _options?: unknown) {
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

  onRunComplete(_contexts: unknown, results: JestAggregatedResultLike = {}): void {
    if (!this.active) return;

    const collected = new Set<string>();
    const passed = new Set<string>();
    const failed = new Set<string>();
    const skipped = new Set<string>();
    const errors = new Set<string>();
    const failures: RawFailure[] = [];

    for (const suite of results.testResults ?? []) {
      const filePath = suite.testFilePath ?? "";
      const rel = filePath
        ? path.isAbsolute(filePath)
          ? path.relative(this.root, filePath).split(path.sep).join("/")
          : filePath.split(path.sep).join("/")
        : "unknown";

      if (suite.testExecError) {
        const errNodeid = `${rel}::<suite-error>`;
        errors.add(errNodeid);
        failures.push({
          nodeid: errNodeid,
          file: rel,
          line: null,
          summary: suite.testExecError.message ?? "Jest suite execution error",
          detail: suite.testExecError.message ?? null,
        });
      }

      for (const assertion of suite.testResults ?? []) {
        const ancestors = Array.isArray(assertion.ancestorTitles) ? assertion.ancestorTitles : [];
        const fullName = [...ancestors, assertion.title ?? "unnamed"].join(" > ");
        const nodeid = `${rel}::${fullName}`;
        collected.add(nodeid);

        const status = assertion.status;
        if (status === "passed") {
          passed.add(nodeid);
        } else if (status === "failed") {
          failed.add(nodeid);
          const firstMsg = assertion.failureMessages?.[0] ?? "Test failed";
          const firstLine = firstMsg.split(/\r?\n/, 1)[0] ?? firstMsg;
          failures.push({
            nodeid,
            file: rel,
            line: null,
            summary: firstLine,
            expected: null,
            actual: null,
            detail: firstMsg,
          });
        } else if (status === "pending" || status === "todo" || status === "disabled") {
          skipped.add(nodeid);
        }
      }
    }

    const exitstatus =
      failed.size > 0 || errors.size > 0 || results.success === false ? 1 : 0;

    this.writeReceipt(
      {
        passed_nodeids: [...passed],
        failed_nodeids: [...failed],
        skipped_nodeids: [...skipped],
        error_nodeids: [...errors],
        exitstatus,
      },
      [...collected],
      failures,
    );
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
