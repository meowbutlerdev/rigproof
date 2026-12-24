/** Sanitization of Jest CLI flags and Node.js environment variables. */

import type { TamperViolation } from "../models.ts";

const FORBIDDEN_EXACT_FLAGS = new Set([
  "-u",
  "--updateSnapshot",
  "--update-snapshot",
  "-t",
  "--testNamePattern",
  "--test-name-pattern",
  "--testPathIgnorePatterns",
  "--testPathPattern",
  "--testPathPatterns",
  "--shard",
  "-o",
  "--onlyChanged",
  "--changedSince",
  "-f",
  "--onlyFailures",
  "--findRelatedTests",
  "-c",
  "--config",
  "--rootDir",
  "--projects",
  "--selectProjects",
  "--reporters",
  "--setupFiles",
  "--setupFilesAfterEnv",
  "--globalSetup",
  "--globalTeardown",
  "--testRunner",
]);

const FORBIDDEN_PREFIX_FLAGS: readonly string[] = [
  "--updateSnapshot=",
  "--update-snapshot=",
  "--testNamePattern=",
  "--test-name-pattern=",
  "--testPathIgnorePatterns=",
  "--testPathPattern=",
  "--testPathPatterns=",
  "--shard=",
  "--changedSince=",
  "--config=",
  "--rootDir=",
  "--projects=",
  "--selectProjects=",
  "--reporters=",
  "--setupFiles=",
  "--setupFilesAfterEnv=",
  "--globalSetup=",
  "--globalTeardown=",
  "--testRunner=",
];

const FORBIDDEN_ENV_VARS: readonly string[] = [
  "NODE_OPTIONS",
  "NODE_PATH",
  "JEST_CONFIG",
];

export function validateExtraArgs(extraArgs: readonly string[]): TamperViolation[] {
  const violations: TamperViolation[] = [];
  for (const arg of extraArgs) {
    if (FORBIDDEN_EXACT_FLAGS.has(arg) || FORBIDDEN_PREFIX_FLAGS.some((p) => arg.startsWith(p))) {
      violations.push({
        code: "TAMPER_FORBIDDEN_FLAG",
        message: `Forbidden Jest flag blocked: ${arg}`,
        detail: "Flags that update snapshots, filter tests, or override config/reporters are prohibited.",
        recovery_command: "Remove the forbidden flag and re-run `rigproof run`.",
      });
    }
  }
  return violations;
}

export function sanitizeEnvironment(baseEnv: NodeJS.ProcessEnv = process.env): {
  env: NodeJS.ProcessEnv;
  violations: TamperViolation[];
} {
  const sanitized: NodeJS.ProcessEnv = { ...baseEnv };
  const violations: TamperViolation[] = [];

  for (const name of FORBIDDEN_ENV_VARS) {
    const val = sanitized[name];
    delete sanitized[name];
    if (val && val.trim().length > 0) {
      violations.push({
        code: "TAMPER_FORBIDDEN_ENV",
        message: `Forbidden environment variable detected: ${name}`,
        detail: `${name} can inject preload hooks or redirect Jest config.`,
        recovery_command: `unset ${name} && rigproof run`,
      });
    }
  }

  return { env: sanitized, violations };
}
