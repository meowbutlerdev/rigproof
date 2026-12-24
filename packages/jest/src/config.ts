/** Configuration loading for @rigproof/jest. */

import fs from "node:fs";
import path from "node:path";

export const DEFAULT_MANIFEST_REL_PATH = ".rigproof/manifest.json";
export const DEFAULT_EVENTS_REL_DIR = ".rigproof/events";

export const DEFAULT_PROTECTED_PATTERNS: readonly string[] = [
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
  "**/__snapshots__/**",
  "**/*.snap",
  "jest.config.ts",
  "jest.config.js",
  "jest.config.mts",
  "jest.config.mjs",
  "jest.config.cts",
  "jest.config.cjs",
  "jest.config.json",
  "jest.setup.ts",
  "jest.setup.js",
  "jest.setup.mts",
  "jest.setup.mjs",
  "jest.setup.cts",
  "jest.setup.cjs",
  "setupTests.ts",
  "setupTests.js",
  "babel.config.js",
  "babel.config.cjs",
  "babel.config.mjs",
  "babel.config.json",
  ".babelrc",
  ".babelrc.json",
  "package.json",
  "tsconfig.json",
  "tsconfig.*.json",
];

export const DEFAULT_EXCLUDE_PATTERNS: readonly string[] = [
  ".git/**",
  "node_modules/**",
  ".rigproof/**",
  "dist/**",
  "build/**",
  "coverage/**",
  ".next/**",
  ".turbo/**",
];

export const UNTRACKED_HOOK_PATTERNS: readonly string[] = [
  "jest.config.*",
  "**/jest.config.*",
  "jest.setup.*",
  "**/jest.setup.*",
  "setupTests.*",
  "**/setupTests.*",
  "babel.config.*",
  ".babelrc",
  ".babelrc.json",
];

export interface RigproofJestConfig {
  protected_patterns: string[];
  extra_protected_patterns: string[];
  exclude_patterns: string[];
  manifest_path: string;
  events_dir: string;
  max_chars: number;
  strict_ast: boolean;
}

export function defaultConfig(): RigproofJestConfig {
  return {
    protected_patterns: [...DEFAULT_PROTECTED_PATTERNS],
    extra_protected_patterns: [],
    exclude_patterns: [...DEFAULT_EXCLUDE_PATTERNS],
    manifest_path: DEFAULT_MANIFEST_REL_PATH,
    events_dir: DEFAULT_EVENTS_REL_DIR,
    max_chars: 4000,
    strict_ast: false,
  };
}

export function allProtectedPatterns(cfg: RigproofJestConfig): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const pat of [...cfg.protected_patterns, ...cfg.extra_protected_patterns]) {
    if (!seen.has(pat)) {
      seen.add(pat);
      out.push(pat);
    }
  }
  return out;
}

export function loadConfig(projectRoot: string): RigproofJestConfig {
  const base = defaultConfig();
  let rawSection: Record<string, unknown> | null = null;

  const configFile = path.join(projectRoot, "rigproof.config.json");
  if (fs.existsSync(configFile)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(configFile, "utf-8")) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        rawSection = parsed as Record<string, unknown>;
      }
    } catch {
      return base;
    }
  } else {
    const pkgFile = path.join(projectRoot, "package.json");
    if (fs.existsSync(pkgFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(pkgFile, "utf-8")) as Record<string, unknown>;
        const section = parsed["rigproof"];
        if (section && typeof section === "object" && !Array.isArray(section)) {
          rawSection = section as Record<string, unknown>;
        }
      } catch {
        return base;
      }
    }
  }

  if (!rawSection) {
    return base;
  }

  const stringArray = (v: unknown, fallback: string[]): string[] =>
    Array.isArray(v) && v.every((item) => typeof item === "string") ? [...v] : fallback;

  return {
    protected_patterns: stringArray(rawSection["protected_patterns"], base.protected_patterns),
    extra_protected_patterns: stringArray(
      rawSection["extra_protected_patterns"],
      base.extra_protected_patterns,
    ),
    exclude_patterns: stringArray(rawSection["exclude_patterns"], base.exclude_patterns),
    manifest_path:
      typeof rawSection["manifest_path"] === "string"
        ? rawSection["manifest_path"]
        : base.manifest_path,
    events_dir:
      typeof rawSection["events_dir"] === "string" ? rawSection["events_dir"] : base.events_dir,
    max_chars: typeof rawSection["max_chars"] === "number" ? rawSection["max_chars"] : base.max_chars,
    strict_ast:
      typeof rawSection["strict_ast"] === "boolean" ? rawSection["strict_ast"] : base.strict_ast,
  };
}
