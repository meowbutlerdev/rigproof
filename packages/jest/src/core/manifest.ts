/** Manifest discovery, canonical HMAC signing, Jest collection, and re-seal lock policy. */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { Manifest, SealedFileEntry, TamperViolation } from "../models.ts";
import { allProtectedPatterns, loadConfig, type RigproofJestConfig } from "../config.ts";
import {
  canonicalJsonBytes,
  hmacSha256Hex,
  sha256Bytes,
  sha256File,
  timingSafeEqualHex,
} from "./canonical.ts";

export const SECRET_KEY_ENV = "RIGPROOF_SECRET_KEY";
export const AGENT_MODE_ENV = "RIGPROOF_AGENT_MODE";

const PRUNED_DIRS = new Set([
  ".git",
  "node_modules",
  ".rigproof",
  "dist",
  "build",
  "coverage",
  ".next",
  ".turbo",
]);

export class RigproofError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RigproofError";
  }
}

export class ManifestNotFoundError extends RigproofError {
  constructor(manifestPath: string) {
    super(`Manifest not found: ${manifestPath}`);
    this.name = "ManifestNotFoundError";
  }
}

export class CollectionError extends RigproofError {
  constructor(message: string) {
    super(message);
    this.name = "CollectionError";
  }
}

export class ResealForbiddenError extends RigproofError {
  readonly violation: TamperViolation;

  constructor(violation: TamperViolation) {
    super(violation.message);
    this.name = "ResealForbiddenError";
    this.violation = violation;
  }
}

function globToRegExp(pattern: string): RegExp {
  const norm = pattern.replace(/\\/g, "/").replace(/^\.\//, "");
  let i = 0;
  let re = "^";
  while (i < norm.length) {
    const ch = norm[i]!;
    if (ch === "*") {
      if (norm[i + 1] === "*") {
        if (norm[i + 2] === "/") {
          re += "(?:.*/)?";
          i += 3;
          continue;
        }
        re += ".*";
        i += 2;
        continue;
      }
      re += "[^/]*";
      i += 1;
    } else if (ch === "?") {
      re += "[^/]";
      i += 1;
    } else {
      re += ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      i += 1;
    }
  }
  re += "$";
  return new RegExp(re);
}

export function matchGlob(relPosix: string, pattern: string): boolean {
  const norm = relPosix.replace(/\\/g, "/").replace(/^\.\//, "");
  return globToRegExp(pattern).test(norm);
}

export function walkWorkspaceFiles(
  projectRoot: string,
  excludePatterns: readonly string[],
): Array<{ relPosix: string; fullPath: string }> {
  const root = path.resolve(projectRoot);
  const out: Array<{ relPosix: string; fullPath: string }> = [];

  const isExcluded = (rel: string): boolean => excludePatterns.some((p) => matchGlob(rel, p));

  const visit = (dir: string): void => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      const relPosix = path.relative(root, fullPath).split(path.sep).join("/");
      if (entry.isDirectory()) {
        if (PRUNED_DIRS.has(entry.name)) continue;
        if (isExcluded(relPosix) || isExcluded(`${relPosix}/x`)) continue;
        visit(fullPath);
      } else if (entry.isFile()) {
        if (isExcluded(relPosix)) continue;
        out.push({ relPosix, fullPath });
      }
    }
  };

  visit(root);
  out.sort((a, b) => a.relPosix.localeCompare(b.relPosix));
  return out;
}

export function discoverProtectedFiles(
  projectRoot: string,
  config?: RigproofJestConfig,
): SealedFileEntry[] {
  const cfg = config ?? loadConfig(projectRoot);
  const patterns = allProtectedPatterns(cfg);
  const entries: SealedFileEntry[] = [];
  for (const { relPosix, fullPath } of walkWorkspaceFiles(projectRoot, cfg.exclude_patterns)) {
    if (patterns.some((pat) => matchGlob(relPosix, pat))) {
      const { size, sha256 } = sha256File(fullPath);
      entries.push({ path: relPosix, size, sha256 });
    }
  }
  return entries;
}

export function canonicalManifestPayload(manifest: Manifest): Buffer {
  const { hmac_sha256: _ignored, ...rest } = manifest;
  void _ignored;
  return canonicalJsonBytes(rest);
}

export function computeManifestHmac(manifest: Manifest, secretKey: Uint8Array): string {
  return hmacSha256Hex(secretKey, canonicalManifestPayload(manifest));
}

export function verifyManifestHmac(manifest: Manifest, secretKey: Uint8Array): boolean {
  if (!manifest.hmac_sha256) {
    return false;
  }
  const expected = computeManifestHmac(manifest, secretKey);
  return timingSafeEqualHex(manifest.hmac_sha256, expected);
}

export function isAgentMode(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = (env[AGENT_MODE_ENV] ?? "").trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes" || raw === "on";
}

export function resolveSecretKey(
  keyFile?: string,
  env: NodeJS.ProcessEnv = process.env,
): Buffer | null {
  if (keyFile) {
    const raw = fs.readFileSync(keyFile).toString("utf-8").trim();
    if (!raw) {
      throw new RigproofError(`Key file is empty: ${keyFile}`);
    }
    return Buffer.from(raw, "utf-8");
  }
  const envVal = (env[SECRET_KEY_ENV] ?? "").trim();
  return envVal ? Buffer.from(envVal, "utf-8") : null;
}

export function resolveManifestPath(
  projectRoot: string,
  manifestPath?: string,
  config?: RigproofJestConfig,
): string {
  if (manifestPath) {
    return path.isAbsolute(manifestPath) ? manifestPath : path.resolve(projectRoot, manifestPath);
  }
  const cfg = config ?? loadConfig(projectRoot);
  return path.resolve(projectRoot, cfg.manifest_path);
}

export function checkResealAllowed(
  projectRoot: string,
  manifestPath: string,
  env: NodeJS.ProcessEnv = process.env,
): void {
  if (isAgentMode(env)) {
    throw new ResealForbiddenError({
      code: "TAMPER_RESEAL_FORBIDDEN",
      message: "Re-sealing is forbidden while RIGPROOF_AGENT_MODE is enabled.",
      path: manifestPath,
      detail: "Coding agents must not regenerate or overwrite the seal manifest.",
      recovery_command: "Fix implementation code instead of re-sealing tests.",
    });
  }

  const rootResolved = path.resolve(projectRoot);
  const manifestResolved = path.resolve(manifestPath);
  const rel = path.relative(rootResolved, manifestResolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new ResealForbiddenError({
      code: "TAMPER_RESEAL_FORBIDDEN",
      message: `Re-sealing external manifest path outside workspace is forbidden: ${manifestPath}`,
      path: manifestPath,
      detail: "External manifests are treated as read-only trust anchors.",
      recovery_command: "Run rigproof verify or rigproof run against this manifest.",
    });
  }

  if (fs.existsSync(manifestResolved)) {
    try {
      fs.accessSync(manifestResolved, fs.constants.W_OK);
    } catch {
      throw new ResealForbiddenError({
        code: "TAMPER_RESEAL_FORBIDDEN",
        message: `Re-sealing read-only manifest is forbidden: ${manifestPath}`,
        path: manifestPath,
        detail: "Manifest file is read-only.",
        recovery_command: "Do not attempt to overwrite a read-only seal manifest.",
      });
    }
  }
}

export function resolveJestBin(projectRoot: string): string | null {
  const localBin = path.join(projectRoot, "node_modules", ".bin", "jest");
  if (fs.existsSync(localBin)) {
    return localBin;
  }
  return null;
}

export function normalizeNodeid(
  projectRoot: string,
  filePath: string,
  ancestorTitles: readonly string[],
  title: string,
): string {
  const rel = path.isAbsolute(filePath)
    ? path.relative(path.resolve(projectRoot), path.resolve(filePath))
    : filePath;
  const posix = rel.split(path.sep).join("/").replace(/^\.\//, "");
  const fullName = [...ancestorTitles, title].filter((s) => s.length > 0).join(" > ");
  return `${posix}::${fullName}`;
}

interface JestJsonAssertion {
  ancestorTitles?: string[];
  title?: string;
  status?: string;
}

interface JestJsonSuite {
  name?: string;
  assertionResults?: JestJsonAssertion[];
}

interface JestJsonOutput {
  numRuntimeErrorTestSuites?: number;
  testResults?: JestJsonSuite[];
}

export function collectExpectedNodeids(
  projectRoot: string,
  options: { jestBin?: string; env?: NodeJS.ProcessEnv } = {},
): { nodeids: string[]; baselineSkipped: string[] } {
  const bin = options.jestBin ?? resolveJestBin(projectRoot);
  if (!bin) {
    throw new CollectionError(
      "Jest binary not found at node_modules/.bin/jest. Install jest in the target project before sealing.",
    );
  }

  const env: NodeJS.ProcessEnv = { ...(options.env ?? process.env) };
  for (const name of ["NODE_OPTIONS", "NODE_PATH", "JEST_CONFIG"]) {
    delete env[name];
  }

  // Use an unsatisfiable testNamePattern (^$) so Jest collects all suites/titles
  // and emits structured JSON without executing any test bodies.
  // Jest may exit 1 when `.snap` files exist (obsolete snapshot notice during a 0-test
  // filtered run) while still emitting valid JSON with numRuntimeErrorTestSuites === 0.
  const proc = spawnSync(
    bin,
    ["--json", "--testNamePattern=^$", "--runInBand", "--passWithNoTests"],
    {
      cwd: projectRoot,
      env,
      encoding: "utf-8",
    },
  );

  if (proc.error) {
    throw new CollectionError(`Failed to spawn jest collection: ${proc.error.message}`);
  }

  let parsed: JestJsonOutput;
  try {
    parsed = JSON.parse(proc.stdout) as JestJsonOutput;
  } catch (err) {
    const snippet = `${proc.stderr ?? ""}\n${proc.stdout ?? ""}`.trim().slice(0, 1000);
    throw new CollectionError(
      `jest collection failed (exit ${proc.status}): ${err instanceof Error ? err.message : String(err)}\n${snippet}`,
    );
  }

  if ((parsed.numRuntimeErrorTestSuites ?? 0) > 0 || !Array.isArray(parsed.testResults)) {
    const snippet = `${proc.stderr ?? ""}\n${proc.stdout ?? ""}`.trim().slice(0, 1000);
    throw new CollectionError(
      `jest collection encountered runtime errors (exit ${proc.status}): ${snippet}`,
    );
  }

  const nodeids = new Set<string>();
  const skipped = new Set<string>();
  for (const suite of parsed.testResults ?? []) {
    const file = typeof suite.name === "string" ? suite.name : "";
    if (!file) continue;
    for (const assertion of suite.assertionResults ?? []) {
      const title = typeof assertion.title === "string" ? assertion.title : "";
      if (!title) continue;
      const ancestors = Array.isArray(assertion.ancestorTitles) ? assertion.ancestorTitles : [];
      const nodeid = normalizeNodeid(projectRoot, file, ancestors, title);
      nodeids.add(nodeid);
      if (assertion.status === "todo") {
        skipped.add(nodeid);
      }
    }
  }

  return {
    nodeids: [...nodeids].sort(),
    baselineSkipped: [...skipped].sort(),
  };
}

export function buildManifest(
  projectRoot: string,
  options: {
    config?: RigproofJestConfig;
    secretKey?: Uint8Array | null;
    expectedNodeids?: string[];
    baselineSkippedNodeids?: string[];
    jestBin?: string;
  } = {},
): Manifest {
  const cfg = options.config ?? loadConfig(projectRoot);
  const files = discoverProtectedFiles(projectRoot, cfg);

  const collected =
    options.expectedNodeids !== undefined
      ? {
          nodeids: [...new Set(options.expectedNodeids)].sort(),
          baselineSkipped: [...new Set(options.baselineSkippedNodeids ?? [])].sort(),
        }
      : collectExpectedNodeids(
          projectRoot,
          options.jestBin !== undefined ? { jestBin: options.jestBin } : {},
        );

  const manifest: Manifest = {
    version: "1.0",
    created_at_utc: new Date().toISOString(),
    protected_patterns: allProtectedPatterns(cfg),
    exclude_patterns: [...cfg.exclude_patterns],
    files,
    expected_nodeids: collected.nodeids,
    expected_test_count: collected.nodeids.length,
    baseline_skipped_nodeids: collected.baselineSkipped,
    hmac_sha256: null,
  };

  if (options.secretKey) {
    manifest.hmac_sha256 = computeManifestHmac(manifest, options.secretKey);
  }

  return manifest;
}

export function saveManifest(manifest: Manifest, manifestPath: string): string {
  fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
  const raw = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, "utf-8");
  const tmpPath = `${manifestPath}.tmp`;
  fs.writeFileSync(tmpPath, raw);
  fs.renameSync(tmpPath, manifestPath);
  return sha256Bytes(raw);
}

export function loadManifest(manifestPath: string): { manifest: Manifest; manifestSha256: string } {
  if (!fs.existsSync(manifestPath)) {
    throw new ManifestNotFoundError(manifestPath);
  }
  const raw = fs.readFileSync(manifestPath);
  const manifest = JSON.parse(raw.toString("utf-8")) as Manifest;
  return { manifest, manifestSha256: sha256Bytes(raw) };
}
