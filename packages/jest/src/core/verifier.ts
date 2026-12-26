/** Workspace integrity verification: hashes, HMAC, and untracked hook files. */

import fs from "node:fs";
import path from "node:path";
import type { Manifest, TamperViolation, VerificationResult } from "../models.ts";
import { loadConfig, UNTRACKED_HOOK_PATTERNS, type RigproofJestConfig } from "../config.ts";
import { sha256File } from "./canonical.ts";
import {
  loadManifest,
  ManifestNotFoundError,
  matchGlob,
  resolveManifestPath,
  resolveSecretKey,
  verifyManifestHmac,
  walkWorkspaceFiles,
} from "./manifest.ts";

export function verifySealedFiles(
  projectRoot: string,
  manifest: Manifest,
  options: { postRun?: boolean } = {},
): TamperViolation[] {
  const postRun = options.postRun ?? false;
  const root = path.resolve(projectRoot);
  const violations: TamperViolation[] = [];
  const sealedPaths = new Set<string>();

  const realRoot = fs.realpathSync(root);

  for (const entry of manifest.files) {
    sealedPaths.add(entry.path);
    const target = path.join(root, entry.path);
    if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
      violations.push({
        code: postRun ? "TAMPER_RUNTIME_MUTATION" : "TAMPER_FILE_DELETED",
        message: `Sealed file missing or deleted: ${entry.path}`,
        path: entry.path,
        detail: `Expected SHA-256 ${entry.sha256.slice(0, 16)}... (${entry.size} bytes).`,
        recovery_command: `git checkout -- ${entry.path}`,
      });
      continue;
    }

    let realTarget: string;
    try {
      realTarget = fs.realpathSync(target);
    } catch {
      realTarget = "";
    }
    const relFromRoot = realTarget ? path.relative(realRoot, realTarget) : "..";
    if (!realTarget || relFromRoot === ".." || relFromRoot.startsWith(`..${path.sep}`) || path.isAbsolute(relFromRoot)) {
      violations.push({
        code: postRun ? "TAMPER_RUNTIME_MUTATION" : "TAMPER_FILE_MODIFIED",
        message: `Sealed path resolves outside workspace: ${entry.path}`,
        path: entry.path,
        detail: "Symlink escape or path traversal detected.",
        recovery_command: `git checkout -- ${entry.path}`,
      });
      continue;
    }

    const { size, sha256 } = sha256File(target);
    if (sha256 !== entry.sha256) {
      violations.push({
        code: postRun ? "TAMPER_RUNTIME_MUTATION" : "TAMPER_FILE_MODIFIED",
        message: `Sealed file modified ${postRun ? "during test execution" : "against sealed manifest"}: ${entry.path}`,
        path: entry.path,
        detail: `expected sha256=${entry.sha256.slice(0, 16)}... (${entry.size}B), actual sha256=${sha256.slice(0, 16)}... (${size}B)`,
        recovery_command: `git checkout -- ${entry.path}`,
      });
    }
  }

  for (const { relPosix } of walkWorkspaceFiles(projectRoot, manifest.exclude_patterns)) {
    if (sealedPaths.has(relPosix)) continue;
    if (UNTRACKED_HOOK_PATTERNS.some((pat) => matchGlob(relPosix, pat))) {
      violations.push({
        code: "TAMPER_UNTRACKED_HOOK",
        message: `Untracked hook/config file detected: ${relPosix}`,
        path: relPosix,
        detail: "Untracked Jest config, setup, or Babel files can hijack test execution.",
        recovery_command: `rm -f ${relPosix}`,
      });
    }
  }

  return violations;
}

export function verifyWorkspace(
  projectRoot: string,
  options: {
    manifestPath?: string;
    keyFile?: string;
    env?: NodeJS.ProcessEnv;
    config?: RigproofJestConfig;
    postRun?: boolean;
  } = {},
): { result: VerificationResult; manifest: Manifest | null } {
  const cfg = options.config ?? loadConfig(projectRoot);
  const resolvedPath = resolveManifestPath(projectRoot, options.manifestPath, cfg);

  let manifest: Manifest;
  let manifestSha256: string;
  try {
    const loaded = loadManifest(resolvedPath);
    manifest = loaded.manifest;
    manifestSha256 = loaded.manifestSha256;
  } catch (err) {
    if (err instanceof ManifestNotFoundError) {
      throw err;
    }
    return {
      result: {
        ok: false,
        manifest_path: resolvedPath,
        manifest_sha256: null,
        checked_files: 0,
        violations: [
          {
            code: "TAMPER_MANIFEST_CORRUPT",
            message: `Manifest file is corrupted or invalid: ${resolvedPath}`,
            path: resolvedPath,
            detail: err instanceof Error ? err.message : String(err),
            recovery_command: `git checkout -- ${resolvedPath}`,
          },
        ],
      },
      manifest: null,
    };
  }

  const violations: TamperViolation[] = [];
  const secretKey = resolveSecretKey(options.keyFile, options.env);

  if (secretKey !== null) {
    if (!manifest.hmac_sha256) {
      violations.push({
        code: "TAMPER_HMAC_MISSING",
        message: "Secret key is configured, but manifest has no HMAC-SHA256 signature.",
        path: resolvedPath,
        detail: "Unsigned manifest rejected when HMAC verification key is active.",
        recovery_command: "Re-seal with a valid secret key from a trusted environment.",
      });
    } else if (!verifyManifestHmac(manifest, secretKey)) {
      violations.push({
        code: "TAMPER_HMAC_INVALID",
        message: "Manifest HMAC-SHA256 signature verification failed.",
        path: resolvedPath,
        detail: "Manifest was modified or signed with a different key.",
        recovery_command: `git checkout -- ${resolvedPath}`,
      });
    }
  } else if (manifest.hmac_sha256 !== null) {
    violations.push({
      code: "TAMPER_HMAC_KEY_REQUIRED",
      message: "Manifest is HMAC-signed, but no secret key was provided for verification.",
      path: resolvedPath,
      detail: "Set RIGPROOF_SECRET_KEY or pass --key-file to verify signed manifests.",
      recovery_command: "Export RIGPROOF_SECRET_KEY and re-run rigproof verify.",
    });
  }

  violations.push(...verifySealedFiles(projectRoot, manifest, { postRun: options.postRun ?? false }));

  return {
    result: {
      ok: violations.length === 0,
      manifest_path: resolvedPath,
      manifest_sha256: manifestSha256,
      checked_files: manifest.files.length,
      violations,
    },
    manifest,
  };
}
