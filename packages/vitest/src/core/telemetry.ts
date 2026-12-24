/** Conflict-free per-run JSONL audit telemetry with SHA-256 hash chaining. */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type {
  AuditRecord,
  AuditSummary,
  RunReport,
  TamperViolation,
  VerificationResult,
} from "../models.ts";
import { loadConfig, type RigproofVitestConfig } from "../config.ts";
import { canonicalJsonBytes, sha256Bytes, timingSafeEqualHex } from "./canonical.ts";

export function generateRunId(now: Date = new Date()): string {
  const pad = (n: number): string => String(n).padStart(2, "0");
  const ts =
    `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}` +
    `T${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}`;
  const shortHex = crypto.randomBytes(4).toString("hex");
  return `${ts}_${shortHex}`;
}

export function computeRecordSha256(record: AuditRecord): string {
  const { record_sha256: _ignored, ...rest } = record;
  void _ignored;
  return sha256Bytes(canonicalJsonBytes(rest));
}

export function verifyRecordSha256(record: AuditRecord): boolean {
  if (!record.record_sha256) {
    return false;
  }
  return timingSafeEqualHex(record.record_sha256, computeRecordSha256(record));
}

export function readGitHeadDirect(projectRoot: string): string | null {
  let current = path.resolve(projectRoot);
  let gitDir: string | null = null;
  while (true) {
    const dotGit = path.join(current, ".git");
    if (fs.existsSync(dotGit)) {
      const stat = fs.statSync(dotGit);
      if (stat.isDirectory()) {
        gitDir = dotGit;
        break;
      }
      if (stat.isFile()) {
        const text = fs.readFileSync(dotGit, "utf-8").trim();
        if (text.startsWith("gitdir:")) {
          const raw = text.slice("gitdir:".length).trim();
          gitDir = path.isAbsolute(raw) ? raw : path.resolve(current, raw);
          break;
        }
      }
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }

  if (!gitDir) return null;
  const headPath = path.join(gitDir, "HEAD");
  if (!fs.existsSync(headPath)) return null;

  const head = fs.readFileSync(headPath, "utf-8").trim();
  if (head.startsWith("ref:")) {
    const refName = head.slice("ref:".length).trim();
    const refPath = path.join(gitDir, refName);
    if (fs.existsSync(refPath)) {
      const sha = fs.readFileSync(refPath, "utf-8").trim();
      return sha.length >= 7 ? sha.slice(0, 7) : null;
    }
    const packedPath = path.join(gitDir, "packed-refs");
    if (fs.existsSync(packedPath)) {
      for (const line of fs.readFileSync(packedPath, "utf-8").split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("^")) continue;
        const parts = trimmed.split(/\s+/);
        if (parts.length === 2 && parts[1] === refName && parts[0]!.length >= 7) {
          return parts[0]!.slice(0, 7);
        }
      }
    }
    return null;
  }
  return head.length >= 7 ? head.slice(0, 7) : null;
}

export function getGitHead(projectRoot: string): string | null {
  try {
    const out = execFileSync("git", ["rev-parse", "--short", "HEAD"], {
      cwd: projectRoot,
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3000,
    }).trim();
    if (out) return out;
  } catch {
    // Fall back to direct .git/HEAD parsing in restricted sandboxes.
  }
  return readGitHeadDirect(projectRoot);
}

function latestRecordHash(eventsDir: string): string | null {
  if (!fs.existsSync(eventsDir)) return null;
  let latestTs = "";
  let latestHash: string | null = null;
  for (const name of fs.readdirSync(eventsDir)) {
    if (!name.endsWith(".jsonl")) continue;
    try {
      const lines = fs
        .readFileSync(path.join(eventsDir, name), "utf-8")
        .split(/\r?\n/)
        .map((ln) => ln.trim())
        .filter((ln) => ln.length > 0);
      for (const line of lines) {
        const rec = JSON.parse(line) as AuditRecord;
        if (rec.record_sha256 && rec.timestamp_utc >= latestTs) {
          latestTs = rec.timestamp_utc;
          latestHash = rec.record_sha256;
        }
      }
    } catch {
      // Skip unreadable/corrupted file when searching latest chain tip.
    }
  }
  return latestHash;
}

export function writeAuditRecord(
  projectRoot: string,
  record: AuditRecord,
  options: { eventsDir?: string; config?: RigproofVitestConfig } = {},
): string {
  const cfg = options.config ?? loadConfig(projectRoot);
  const evDir = options.eventsDir ?? path.resolve(projectRoot, cfg.events_dir);
  fs.mkdirSync(evDir, { recursive: true });

  const finalized: AuditRecord = {
    ...record,
    prev_record_sha256: record.prev_record_sha256 ?? latestRecordHash(evDir),
    git_head: record.git_head ?? getGitHead(projectRoot),
    record_sha256: "",
  };
  finalized.record_sha256 = computeRecordSha256(finalized);

  const outPath = path.join(evDir, `${finalized.run_id}.jsonl`);
  fs.writeFileSync(outPath, `${JSON.stringify(finalized)}\n`, "utf-8");
  return outPath;
}

export function recordRunEvent(
  projectRoot: string,
  report: RunReport,
  command: string,
  config?: RigproofVitestConfig,
): string {
  return writeAuditRecord(
    projectRoot,
    {
      run_id: report.run_id,
      timestamp_utc: report.timestamp_utc,
      command,
      mode: report.mode,
      status: report.status,
      partial_run: report.partial_run,
      certified_pass: report.certified_pass,
      tamper_violations: report.tamper_violations,
      summary: report.summary,
      failed_nodeids: report.failed_nodeids,
      manifest_sha256: report.manifest_sha256,
      git_head: null,
      prev_record_sha256: null,
      record_sha256: "",
    },
    config ? { config } : {},
  );
}

export function recordVerifyEvent(
  projectRoot: string,
  verification: VerificationResult,
  command = "rigproof verify",
  config?: RigproofVitestConfig,
): string {
  const now = new Date();
  return writeAuditRecord(
    projectRoot,
    {
      run_id: generateRunId(now),
      timestamp_utc: now.toISOString(),
      command,
      mode: "verify",
      status: verification.ok ? "PASSED" : "TAMPER_DETECTED",
      partial_run: false,
      certified_pass: false,
      tamper_violations: verification.violations,
      summary: { passed: 0, failed: 0, skipped: 0, errors: 0, duration_ms: 0 },
      failed_nodeids: [],
      manifest_sha256: verification.manifest_sha256,
      git_head: null,
      prev_record_sha256: null,
      record_sha256: "",
    },
    config ? { config } : {},
  );
}

export function recordSealEvent(
  projectRoot: string,
  options: {
    ok: boolean;
    manifestSha256?: string | null;
    violations?: TamperViolation[];
    command?: string;
    config?: RigproofVitestConfig;
  },
): string {
  const now = new Date();
  return writeAuditRecord(
    projectRoot,
    {
      run_id: generateRunId(now),
      timestamp_utc: now.toISOString(),
      command: options.command ?? "rigproof seal",
      mode: "seal",
      status: options.ok ? "PASSED" : "TAMPER_DETECTED",
      partial_run: false,
      certified_pass: false,
      tamper_violations: options.violations ?? [],
      summary: { passed: 0, failed: 0, skipped: 0, errors: 0, duration_ms: 0 },
      failed_nodeids: [],
      manifest_sha256: options.manifestSha256 ?? null,
      git_head: null,
      prev_record_sha256: null,
      record_sha256: "",
    },
    options.config ? { config: options.config } : {},
  );
}

export function loadAuditRecords(
  projectRoot: string,
  options: { eventsDir?: string; last?: number; config?: RigproofVitestConfig } = {},
): { records: AuditRecord[]; corruptedFiles: string[] } {
  const cfg = options.config ?? loadConfig(projectRoot);
  const evDir = options.eventsDir ?? path.resolve(projectRoot, cfg.events_dir);
  if (!fs.existsSync(evDir)) {
    return { records: [], corruptedFiles: [] };
  }

  const entries: Array<{ rec: AuditRecord; name: string }> = [];
  const corruptedFiles: string[] = [];

  for (const name of fs.readdirSync(evDir).sort()) {
    if (!name.endsWith(".jsonl")) continue;
    const fullPath = path.join(evDir, name);
    try {
      const lines = fs
        .readFileSync(fullPath, "utf-8")
        .split(/\r?\n/)
        .map((ln) => ln.trim())
        .filter((ln) => ln.length > 0);
      for (const line of lines) {
        const rec = JSON.parse(line) as AuditRecord;
        if (!verifyRecordSha256(rec) && !corruptedFiles.includes(name)) {
          corruptedFiles.push(name);
        }
        entries.push({ rec, name });
      }
    } catch {
      if (!corruptedFiles.includes(name)) {
        corruptedFiles.push(name);
      }
    }
  }

  entries.sort((a, b) =>
    a.rec.timestamp_utc === b.rec.timestamp_utc
      ? a.rec.run_id.localeCompare(b.rec.run_id)
      : a.rec.timestamp_utc.localeCompare(b.rec.timestamp_utc),
  );

  let expectedPrev: string | null = null;
  for (const { rec, name } of entries) {
    if (expectedPrev === null) {
      if (rec.prev_record_sha256 !== null && !corruptedFiles.includes(name)) {
        corruptedFiles.push(name);
      }
    } else if (
      (!rec.prev_record_sha256 || !timingSafeEqualHex(rec.prev_record_sha256, expectedPrev)) &&
      !corruptedFiles.includes(name)
    ) {
      corruptedFiles.push(name);
    }
    expectedPrev = rec.record_sha256;
  }

  const records = entries.map((e) => e.rec);

  if (options.last && options.last > 0) {
    return { records: records.slice(-options.last), corruptedFiles };
  }
  return { records, corruptedFiles };
}

export function summarizeAudit(
  projectRoot: string,
  options: { eventsDir?: string; last?: number; config?: RigproofVitestConfig } = {},
): AuditSummary {
  const { records: allRecords, corruptedFiles } = loadAuditRecords(projectRoot, {
    ...(options.eventsDir !== undefined ? { eventsDir: options.eventsDir } : {}),
    ...(options.config !== undefined ? { config: options.config } : {}),
  });
  const last = options.last ?? 20;
  const recent = last > 0 ? allRecords.slice(-last) : allRecords;

  const runRecords = allRecords.filter((r) => r.mode === "full" || r.mode === "focus");
  const sealEvents = allRecords.filter((r) => r.mode === "seal").length;
  const tamperAttempts = allRecords.filter((r) => r.status === "TAMPER_DETECTED").length;
  const passedRuns = runRecords.filter((r) => r.status === "PASSED").length;
  const failedRuns = runRecords.filter((r) => r.status === "FAILED").length;
  const lastRun = runRecords.length > 0 ? runRecords[runRecords.length - 1]! : null;

  return {
    total_events: allRecords.length,
    total_runs: runRecords.length,
    seal_events: sealEvents,
    passed_runs: passedRuns,
    failed_runs: failedRuns,
    tamper_attempts: tamperAttempts,
    last_run_status: lastRun ? lastRun.status : null,
    last_run_mode: lastRun ? lastRun.mode : null,
    last_run_certified_pass: lastRun ? lastRun.certified_pass : false,
    integrity_ok: corruptedFiles.length === 0,
    corrupted_files: corruptedFiles,
    events: recent,
  };
}
