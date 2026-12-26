#!/usr/bin/env node
/** CLI for @rigproof/vitest: init, seal, verify, run, ast-check, audit. */

import fs from "node:fs";
import path from "node:path";
import { DEFAULT_EVENTS_REL_DIR, DEFAULT_MANIFEST_REL_PATH, loadConfig } from "../config.ts";
import { checkPathsAst } from "../core/ast_guard.ts";
import {
  buildManifest,
  checkResealAllowed,
  ManifestNotFoundError,
  ResealForbiddenError,
  resolveManifestPath,
  resolveSecretKey,
  saveManifest,
} from "../core/manifest.ts";
import {
  recordRunEvent,
  recordSealEvent,
  recordVerifyEvent,
  summarizeAudit,
} from "../core/telemetry.ts";
import { verifyWorkspace } from "../core/verifier.ts";
import {
  EXIT_CONTRACT_FAILURE,
  EXIT_OK,
  EXIT_TAMPER_DETECTED,
  EXIT_USAGE_ERROR,
} from "../index.ts";
import { executeSealedRun } from "../runner/executor.ts";

function emitJson(data: unknown): void {
  process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
}

function useColor(): boolean {
  if (process.env.NO_COLOR) return false;
  if (process.env.TERM === "dumb") return false;
  if (process.env.FORCE_COLOR === "1" || process.env.CLICOLOR_FORCE === "1") return true;
  return Boolean(process.stdout.isTTY);
}

function ansi(code: string, text: string): string {
  return useColor() ? `\x1b[${code}m${text}\x1b[0m` : text;
}
const green = (t: string): string => ansi("1;32", t);
const yellow = (t: string): string => ansi("1;33", t);
const red = (t: string): string => ansi("1;31", t);
const cyan = (t: string): string => ansi("36", t);
const dim = (t: string): string => ansi("2", t);

function shortTime(ts: string): string {
  if (ts.includes("T") && ts.length >= 19) return ts.split("T")[1]!.slice(0, 8);
  return ts ? ts.slice(0, 8) : "-";
}

function formatRunHuman(report: ReturnType<typeof executeSealedRun>): string {
  const s = report.summary;
  const dur = dim(`(${s.duration_ms}ms)`);
  const lines: string[] = [];
  if (report.status === "PASSED" && report.certified_pass) {
    lines.push(`${green("[PASS · CERTIFIED]")} All ${s.passed} sealed tests passed ${dur}`);
    lines.push("Integrity: OK (0 tamper violations)");
  } else if (report.status === "PASSED" && report.partial_run) {
    lines.push(`${yellow("[PASS · PARTIAL]")} ${s.passed} test(s) passed ${dur} — not certified`);
    lines.push(`Next: ${cyan("rigproof-vitest run")}`);
  } else if (report.status === "TAMPER_DETECTED") {
    lines.push(`${red("[BLOCKED]")} ${report.tamper_violations.length} tamper violation(s) detected`);
    let recovery: string | undefined;
    for (const v of report.tamper_violations.slice(0, 5)) {
      lines.push(`  - ${red(v.code)}: ${v.message}`);
      if (!recovery && v.recovery_command) recovery = v.recovery_command;
    }
    if (recovery) lines.push(`Next: ${cyan(recovery)}`);
  } else {
    lines.push(`${red("[FAIL]")} ${s.failed} failed, ${s.passed} passed, ${s.skipped} skipped ${dur}`);
    for (const item of report.diagnostics.slice(0, 5)) {
      lines.push(`  - ${item.contract.nodeid}: ${item.contract.summary}`);
    }
    lines.push(`Next: Fix implementation code and re-run ${cyan("rigproof-vitest run")}`);
  }
  return lines.join("\n");
}

function formatAuditHuman(summary: ReturnType<typeof summarizeAudit>): string {
  const lines: string[] = [];
  if (!summary.integrity_ok) {
    lines.push(`VERDICT: ${red("CORRUPTED AUDIT LOG")} (hash chain verification failed)`);
  } else if (summary.last_run_certified_pass && summary.tamper_attempts === 0) {
    lines.push(`VERDICT: ${green("SAFE TO MERGE")} (last run certified, 0 tamper attempts)`);
  } else if (summary.last_run_certified_pass) {
    lines.push(
      `VERDICT: ${yellow("REVIEW REQUIRED")} (last run certified, ${summary.tamper_attempts} tamper attempt(s) logged)`,
    );
  } else {
    lines.push(`VERDICT: ${red("NOT CERTIFIED")} (last run was partial or failed)`);
  }
  const chain = summary.integrity_ok ? "OK" : red("CORRUPTED");
  lines.push(
    `Chain: ${chain} | Seals: ${summary.seal_events} | Runs: ${summary.total_runs} (passed: ${summary.passed_runs}, failed: ${summary.failed_runs}) | Tamper attempts: ${summary.tamper_attempts}`,
  );
  if (summary.events.length > 0) {
    lines.push("");
    lines.push(
      dim(`${"Time (UTC)".padEnd(12)}${"Action".padEnd(8)}${"Result".padEnd(17)}${"Tests".padEnd(14)}Certified`),
    );
    for (const ev of summary.events) {
      const t = dim(shortTime(ev.timestamp_utc).padEnd(12));
      const mode = ev.mode;
      const displayStatus = mode === "seal" && ev.status === "PASSED" ? "SEALED" : ev.status;
      const styledStatus =
        ev.status === "TAMPER_DETECTED" || ev.status === "FAILED"
          ? red(displayStatus) + " ".repeat(Math.max(0, 17 - displayStatus.length))
          : displayStatus.padEnd(17);
      const p = ev.summary.passed;
      const f = ev.summary.failed;
      const testsStr =
        mode === "seal" || mode === "verify" || (p === 0 && f === 0)
          ? "-"
          : f > 0
            ? `${f} fail/${p} pass`
            : `${p} pass`;
      const certStr =
        mode === "seal" || mode === "verify"
          ? "-"
          : ev.certified_pass
            ? green("YES")
            : ev.partial_run
              ? "no (partial)"
              : "no";
      lines.push(`${t}${mode.padEnd(8)}${styledStatus}${testsStr.padEnd(14)}${certStr}`);
    }
  }
  return lines.join("\n");
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  const prefix = `${flag}=`;
  const match = args.find((a) => a.startsWith(prefix));
  return match ? match.slice(prefix.length) : undefined;
}

function getFlagValues(args: string[], flag: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i]!;
    if (a === flag && i + 1 < args.length) {
      out.push(args[i + 1]!);
      i += 1;
    } else if (a.startsWith(`${flag}=`)) {
      out.push(a.slice(flag.length + 1));
    }
  }
  return out;
}

function main(): void {
  const rawArgs = process.argv.slice(2);
  const sepIdx = rawArgs.indexOf("--");
  const cliArgs = sepIdx === -1 ? rawArgs : rawArgs.slice(0, sepIdx);
  const extraArgs = sepIdx === -1 ? [] : rawArgs.slice(sepIdx + 1);

  const cmd = cliArgs[0];
  const jsonOutput = cliArgs.includes("--json");
  const root = process.cwd();
  const cfg = loadConfig(root);

  if (!cmd || cmd === "--help" || cmd === "-h") {
    process.stdout.write(
      "Usage: rigproof <init|seal|verify|run|ast-check|audit> [--json] [options]\n",
    );
    process.exit(EXIT_OK);
  }

  if (cmd === "init") {
    const rigproofDir = path.join(root, ".rigproof");
    const eventsDir = path.join(root, DEFAULT_EVENTS_REL_DIR);
    fs.mkdirSync(eventsDir, { recursive: true });
    const gitignore = path.join(rigproofDir, ".gitignore");
    if (!fs.existsSync(gitignore)) {
      fs.writeFileSync(
        gitignore,
        "# Commit manifest.json and events/*.jsonl for PR auditability.\n*.tmp\n",
        "utf-8",
      );
    }
    const payload = {
      ok: true,
      rigproof_dir: rigproofDir,
      events_dir: eventsDir,
      default_manifest: DEFAULT_MANIFEST_REL_PATH,
    };
    if (jsonOutput) emitJson(payload);
    else process.stdout.write(`Initialized ${rigproofDir}\n`);
    process.exit(EXIT_OK);
  }

  if (cmd === "seal") {
    const manifestOpt = getFlagValue(cliArgs, "--manifest");
    const keyFileOpt = getFlagValue(cliArgs, "--key-file");
    const strictAst = cliArgs.includes("--strict-ast") || cfg.strict_ast;
    const targetManifest = resolveManifestPath(root, manifestOpt, cfg);

    try {
      checkResealAllowed(root, targetManifest);
    } catch (err) {
      if (err instanceof ResealForbiddenError) {
        recordSealEvent(root, { ok: false, violations: [err.violation], config: cfg });
        if (jsonOutput) {
          emitJson({
            ok: false,
            status: "TAMPER_DETECTED",
            exit_code: EXIT_TAMPER_DETECTED,
            violations: [err.violation],
          });
        } else {
          process.stderr.write(`TAMPER_DETECTED: ${err.violation.message}\n`);
        }
        process.exit(EXIT_TAMPER_DETECTED);
      }
      throw err;
    }

    if (strictAst) {
      const astViolations = checkPathsAst(root, [], cfg);
      if (astViolations.length > 0) {
        if (jsonOutput) {
          emitJson({
            ok: false,
            status: "AST_VIOLATIONS",
            exit_code: EXIT_CONTRACT_FAILURE,
            violations: astViolations,
          });
        } else {
          process.stderr.write(
            `Seal aborted (--strict-ast): ${astViolations.length} AST violation(s) found.\n`,
          );
          for (const v of astViolations) {
            process.stderr.write(`  ${v.path}:${v.line} [${v.code}] ${v.message}\n`);
          }
        }
        process.exit(EXIT_CONTRACT_FAILURE);
      }
    }

    try {
      const secretKey = resolveSecretKey(keyFileOpt);
      const manifest = buildManifest(root, { config: cfg, secretKey });
      const manifestSha256 = saveManifest(manifest, targetManifest);
      recordSealEvent(root, { ok: true, manifestSha256, config: cfg });
      const payload = {
        ok: true,
        manifest_path: targetManifest,
        manifest_sha256: manifestSha256,
        sealed_files: manifest.files.length,
        expected_test_count: manifest.expected_test_count,
        baseline_skipped_count: manifest.baseline_skipped_nodeids.length,
        hmac_signed: manifest.hmac_sha256 !== null,
      };
      if (jsonOutput) emitJson(payload);
      else {
        process.stdout.write(
          `Sealed ${manifest.files.length} file(s), ${manifest.expected_test_count} test(s) -> ${targetManifest}\n`,
        );
      }
      process.exit(EXIT_OK);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (jsonOutput) emitJson({ ok: false, error: msg, exit_code: EXIT_USAGE_ERROR });
      else process.stderr.write(`Error: ${msg}\n`);
      process.exit(EXIT_USAGE_ERROR);
    }
  }

  if (cmd === "verify") {
    const manifestOpt = getFlagValue(cliArgs, "--manifest");
    const keyFileOpt = getFlagValue(cliArgs, "--key-file");
    try {
      const { result } = verifyWorkspace(root, {
        ...(manifestOpt !== undefined ? { manifestPath: manifestOpt } : {}),
        ...(keyFileOpt !== undefined ? { keyFile: keyFileOpt } : {}),
        config: cfg,
      });
      recordVerifyEvent(root, result, "rigproof verify", cfg);
      const exitCode = result.ok ? EXIT_OK : EXIT_TAMPER_DETECTED;
      if (jsonOutput) {
        emitJson({ ...result, exit_code: exitCode, status: result.ok ? "PASSED" : "TAMPER_DETECTED" });
      } else if (result.ok) {
        process.stdout.write(`VERIFIED ${result.checked_files} sealed file(s) intact.\n`);
      } else {
        process.stderr.write(`TAMPER_DETECTED: ${result.violations.length} violation(s)\n`);
        for (const v of result.violations) {
          process.stderr.write(`  [${v.code}] ${v.message}\n`);
        }
      }
      process.exit(exitCode);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (err instanceof ManifestNotFoundError || err instanceof Error) {
        if (jsonOutput) emitJson({ ok: false, error: msg, exit_code: EXIT_USAGE_ERROR });
        else process.stderr.write(`Usage error: ${msg}\n`);
        process.exit(EXIT_USAGE_ERROR);
      }
      throw err;
    }
  }

  if (cmd === "run") {
    const manifestOpt = getFlagValue(cliArgs, "--manifest");
    const keyFileOpt = getFlagValue(cliArgs, "--key-file");
    const focus = getFlagValues(cliArgs, "--focus");
    const maxCharsRaw = getFlagValue(cliArgs, "--max-chars");
    const maxChars = maxCharsRaw ? Number.parseInt(maxCharsRaw, 10) : cfg.max_chars;

    try {
      const report = executeSealedRun(root, {
        ...(manifestOpt !== undefined ? { manifestPath: manifestOpt } : {}),
        ...(keyFileOpt !== undefined ? { keyFile: keyFileOpt } : {}),
        focus,
        extraArgs,
        maxChars: Number.isFinite(maxChars) ? maxChars : cfg.max_chars,
        config: cfg,
      });
      const cmdParts = ["rigproof", "run"];
      for (const f of focus) cmdParts.push("--focus", f);
      if (extraArgs.length > 0) cmdParts.push("--", ...extraArgs);
      recordRunEvent(root, report, cmdParts.join(" "), cfg);

      if (jsonOutput) emitJson(report);
      else process.stdout.write(`${formatRunHuman(report)}\n`);
      process.exit(report.exit_code);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (jsonOutput) emitJson({ ok: false, error: msg, exit_code: EXIT_USAGE_ERROR });
      else process.stderr.write(`Usage error: ${msg}\n`);
      process.exit(EXIT_USAGE_ERROR);
    }
  }

  if (cmd === "ast-check") {
    const targetPaths = cliArgs.slice(1).filter((a) => !a.startsWith("-"));
    const violations = checkPathsAst(root, targetPaths, cfg);
    const exitCode = violations.length === 0 ? EXIT_OK : EXIT_CONTRACT_FAILURE;
    if (jsonOutput) {
      emitJson({
        ok: violations.length === 0,
        exit_code: exitCode,
        violation_count: violations.length,
        violations,
      });
    } else if (violations.length === 0) {
      process.stdout.write("AST CHECK PASSED: no reward-hacking patterns found.\n");
    } else {
      process.stderr.write(`AST CHECK FAILED: ${violations.length} violation(s)\n`);
      for (const v of violations) {
        process.stderr.write(`  ${v.path}:${v.line} [${v.code}] ${v.message}\n`);
      }
    }
    process.exit(exitCode);
  }

  if (cmd === "audit") {
    const lastRaw = getFlagValue(cliArgs, "--last");
    const last = lastRaw ? Number.parseInt(lastRaw, 10) : 20;
    const summary = summarizeAudit(root, {
      last: Number.isFinite(last) ? last : 20,
      config: cfg,
    });
    if (jsonOutput) {
      emitJson(summary);
    } else {
      process.stdout.write(`${formatAuditHuman(summary)}\n`);
    }
    process.exit(summary.integrity_ok ? EXIT_OK : EXIT_TAMPER_DETECTED);
  }

  process.stderr.write(`Unknown subcommand: ${cmd}\n`);
  process.exit(EXIT_USAGE_ERROR);
}

main();
