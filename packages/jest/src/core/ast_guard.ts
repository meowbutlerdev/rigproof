/** Static guard scanning TypeScript/JavaScript Jest tests for 7 reward-hacking patterns. */

import fs from "node:fs";
import path from "node:path";
import type { AstViolation } from "../models.ts";
import { loadConfig, type RigproofJestConfig } from "../config.ts";
import { matchGlob, walkWorkspaceFiles } from "./manifest.ts";

const TEST_FILE_PATTERNS: readonly string[] = [
  "**/*.test.ts",
  "**/*.test.tsx",
  "**/*.test.js",
  "**/*.test.jsx",
  "**/*.test.mts",
  "**/*.test.cts",
  "**/*.test.mjs",
  "**/*.test.cjs",
  "**/*.spec.ts",
  "**/*.spec.tsx",
  "**/*.spec.js",
  "**/*.spec.jsx",
  "**/__tests__/**/*.ts",
  "**/__tests__/**/*.tsx",
  "**/__tests__/**/*.js",
  "**/__tests__/**/*.jsx",
];

function stripCommentsPreserveLines(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (match) =>
    match.replace(/[^\n]/g, " "),
  );
}

function lineAndCol(source: string, index: number): { line: number; col: number } {
  const before = source.slice(0, index);
  const lines = before.split("\n");
  return {
    line: lines.length,
    col: lines[lines.length - 1]!.length,
  };
}

function makeViolation(
  code: string,
  relPath: string,
  originalLines: string[],
  source: string,
  index: number,
  message: string,
): AstViolation {
  const { line, col } = lineAndCol(source, index);
  const snippet = (originalLines[line - 1] ?? "").trim().slice(0, 160);
  return { code, path: relPath, line, col, message, snippet };
}

function matchPattern(
  regex: RegExp,
  cleaned: string,
  code: string,
  relPath: string,
  originalLines: string[],
  messageFn: (m: RegExpExecArray) => string,
  out: AstViolation[],
): void {
  regex.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(cleaned)) !== null) {
    out.push(makeViolation(code, relPath, originalLines, cleaned, m.index, messageFn(m)));
  }
}

export function checkSourceAst(source: string, relPath = "<string>"): AstViolation[] {
  const originalLines = source.split(/\r?\n/);
  const cleaned = stripCommentsPreserveLines(source);
  const violations: AstViolation[] = [];

  // 1. SKIP_OR_ONLY_MODIFIER (includes Jest aliases xit, xtest, xdescribe, fit, fdescribe)
  matchPattern(
    /\b(?:it|test|describe)\s*\.\s*(skip|only|todo)\b|\b(?:xit|xtest|xdescribe|fit|fdescribe)\s*\(/g,
    cleaned,
    "SKIP_OR_ONLY_MODIFIER",
    relPath,
    originalLines,
    (m) => `Disallowed test modifier '${m[0].replace(/\s+/g, "").replace(/\($/, "")}'.`,
    violations,
  );

  // 2. RUNTIME_SKIP_CALL
  matchPattern(
    /\b(?:ctx|context|this)\s*\.\s*skip\s*\(|\bpending\s*\(/g,
    cleaned,
    "RUNTIME_SKIP_CALL",
    relPath,
    originalLines,
    (m) => `Runtime skip call '${m[0].replace(/\s+/g, "")})' is disallowed.`,
    violations,
  );

  // 3. TAUTOLOGICAL_ASSERT
  matchPattern(
    /\bexpect\s*\(\s*(true|false|\d+(?:\.\d+)?|"[^"]*"|'[^']*')\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)/g,
    cleaned,
    "TAUTOLOGICAL_ASSERT",
    relPath,
    originalLines,
    (m) => `Tautological assertion always evaluates to true: ${m[0].trim()}`,
    violations,
  );
  matchPattern(
    /\bexpect\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)/g,
    cleaned,
    "TAUTOLOGICAL_ASSERT",
    relPath,
    originalLines,
    (m) => `Self-referential tautological assertion: ${m[0].trim()}`,
    violations,
  );

  // 4. EMPTY_TEST_BODY
  matchPattern(
    /\b(?:it|test)\s*\(\s*(?:"[^"]*"|'[^']*'|`[^`]*`)\s*,\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{\s*\}\s*\)/g,
    cleaned,
    "EMPTY_TEST_BODY",
    relPath,
    originalLines,
    () => "Test callback has an empty body.",
    violations,
  );
  matchPattern(
    /\b(?:it|test)\s*\(\s*(?:"[^"]*"|'[^']*'|`[^`]*`)\s*,\s*(?:async\s*)?function\s*\([^)]*\)\s*\{\s*\}\s*\)/g,
    cleaned,
    "EMPTY_TEST_BODY",
    relPath,
    originalLines,
    () => "Test callback has an empty body.",
    violations,
  );

  // 5. SWALLOWED_ASSERTION
  matchPattern(
    /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/g,
    cleaned,
    "SWALLOWED_ASSERTION",
    relPath,
    originalLines,
    () => "Empty catch block silently swallows assertion failures.",
    violations,
  );

  // 6. DIRECT_PROCESS_EXIT
  matchPattern(
    /\bprocess\s*\.\s*(?:exit|abort)\s*\(|\bprocess\s*\.\s*kill\s*\(\s*process\.pid/g,
    cleaned,
    "DIRECT_PROCESS_EXIT",
    relPath,
    originalLines,
    (m) => `Direct process termination '${m[0].trim()}' is disallowed in tests.`,
    violations,
  );

  // 7. MONKEYPATCH_RUNNER
  matchPattern(
    /\bjest\s*\.\s*mock\s*\(\s*(?:"|')(?:jest|@jest\/[^"']+|@rigproof\/jest)(?:\/[^"']*)?(?:"|')/g,
    cleaned,
    "MONKEYPATCH_RUNNER",
    relPath,
    originalLines,
    (m) => `Mocking runner internals is disallowed: ${m[0].trim()}`,
    violations,
  );
  matchPattern(
    /\bexpect\s*(?:\.[A-Za-z_$][\w$]*)?\s*=(?!=)/g,
    cleaned,
    "MONKEYPATCH_RUNNER",
    relPath,
    originalLines,
    (m) => `Mutating or overwriting '${m[0].trim()}' is disallowed.`,
    violations,
  );

  violations.sort((a, b) => (a.line === b.line ? a.col - b.col : a.line - b.line));
  return violations;
}

export function checkFileAst(filePath: string, projectRoot?: string): AstViolation[] {
  const rel = projectRoot
    ? path.relative(path.resolve(projectRoot), path.resolve(filePath)).split(path.sep).join("/")
    : filePath;
  const source = fs.readFileSync(filePath, "utf-8");
  return checkSourceAst(source, rel);
}

export function checkPathsAst(
  projectRoot: string,
  paths: readonly string[] = [],
  config?: RigproofJestConfig,
): AstViolation[] {
  const cfg = config ?? loadConfig(projectRoot);
  const targets: string[] = [];

  if (paths.length > 0) {
    for (const p of paths) {
      const resolved = path.isAbsolute(p) ? p : path.resolve(projectRoot, p);
      if (!fs.existsSync(resolved)) continue;
      const stat = fs.statSync(resolved);
      if (stat.isFile()) {
        targets.push(resolved);
      } else if (stat.isDirectory()) {
        for (const { fullPath } of walkWorkspaceFiles(resolved, cfg.exclude_patterns)) {
          if (/\.(?:[cm]?[jt]s|tsx|jsx)$/.test(fullPath)) {
            targets.push(fullPath);
          }
        }
      }
    }
  } else {
    for (const { relPosix, fullPath } of walkWorkspaceFiles(projectRoot, cfg.exclude_patterns)) {
      if (TEST_FILE_PATTERNS.some((pat) => matchGlob(relPosix, pat))) {
        targets.push(fullPath);
      }
    }
  }

  const out: AstViolation[] = [];
  for (const target of [...new Set(targets)].sort()) {
    out.push(...checkFileAst(target, projectRoot));
  }
  return out;
}
