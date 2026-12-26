import Foundation
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif
import RigProofCore

private let cliVersion = "0.1.0" // x-release-please-version

private func printHelp() {
    print("""
    rigproof \(cliVersion) — Tamper-evident test runner for SwiftPM / XCTest

    USAGE:
      rigproof <subcommand> [options] [-- <swift-test-args>...]

    SUBCOMMANDS:
      init        Initialize .rigproof/ directory and default config.json
      seal        Seal protected tests, snapshots, Package.swift, and expected nodeids
      verify      Verify manifest HMAC, SHA-256 hashes, and untracked hooks
      run         Execute sealed `swift test` with runtime integrity verification
      ast-check   Scan Swift test files for cheating patterns
      audit       Verify and summarize .rigproof/events/*.jsonl hash chain

    COMMON OPTIONS:
      --project-root <path>   Workspace root directory (default: current directory)
      --manifest <path>       Custom manifest path (default: .rigproof/manifest.json)
      --key-file <path>       File containing HMAC-SHA256 secret key
      --strict-ast            Fail seal/verify if static cheating patterns are detected
      --focus <nodeid>        Run a subset of tests (partial_run=true, non-certified)
      --max-chars <n>         Maximum diagnostic payload characters (default: 4000)
      --last <n>              Number of recent audit events to summarize (default: 20)
      --json                  Emit structured JSON output
      -h, --help              Show this help message
      -V, --version           Show version
    """)
}

private func printJSON(_ value: JSONValue) {
    print(value.toPrettyString())
}

private func useColor() -> Bool {
    let env = ProcessInfo.processInfo.environment
    if let noColor = env["NO_COLOR"], !noColor.isEmpty { return false }
    if env["TERM"] == "dumb" { return false }
    if env["FORCE_COLOR"] == "1" || env["CLICOLOR_FORCE"] == "1" { return true }
    return isatty(STDOUT_FILENO) != 0
}

private func ansi(_ code: String, _ text: String) -> String {
    useColor() ? "\u{001B}[\(code)m\(text)\u{001B}[0m" : text
}
private func green(_ t: String) -> String { ansi("1;32", t) }
private func yellow(_ t: String) -> String { ansi("1;33", t) }
private func red(_ t: String) -> String { ansi("1;31", t) }
private func cyan(_ t: String) -> String { ansi("36", t) }
private func dim(_ t: String) -> String { ansi("2", t) }

private func formatRunHuman(_ report: RunReport) -> String {
    let s = report.summary
    let dur = dim("(\(s.durationMs)ms)")
    var lines: [String] = []
    if report.status == "PASSED" && report.certifiedPass {
        lines.append("\(green("[PASS · CERTIFIED]")) All \(s.passed) sealed tests passed \(dur)")
        lines.append("Integrity: OK (0 tamper violations)")
    } else if report.status == "PASSED" && report.partialRun {
        lines.append("\(yellow("[PASS · PARTIAL]")) \(s.passed) test(s) passed \(dur) — not certified")
        lines.append("Next: \(cyan("rigproof run"))")
    } else if report.status == "TAMPER_DETECTED" {
        lines.append("\(red("[BLOCKED]")) \(report.tamperViolations.count) tamper violation(s) detected")
        var recovery: String? = nil
        for v in report.tamperViolations.prefix(5) {
            lines.append("  - \(red(v.code)): \(v.message)")
            if recovery == nil, let rc = v.recoveryCommand { recovery = rc }
        }
        if let rc = recovery { lines.append("Next: \(cyan(rc))") }
    } else {
        lines.append("\(red("[FAIL]")) \(s.failed) failed, \(s.passed) passed, \(s.skipped) skipped \(dur)")
        for item in report.diagnostics.prefix(5) {
            lines.append("  - \(item.contract.nodeid): \(item.contract.summary)")
        }
        lines.append("Next: Fix implementation code and re-run \(cyan("rigproof run"))")
    }
    return lines.joined(separator: "\n")
}

private func formatAuditHuman(_ summary: AuditSummary) -> String {
    var lines: [String] = []
    if !summary.integrityOk {
        lines.append("VERDICT: \(red("CORRUPTED AUDIT LOG")) (hash chain verification failed)")
    } else if summary.lastRunCertifiedPass && summary.tamperAttempts == 0 {
        lines.append("VERDICT: \(green("SAFE TO MERGE")) (last run certified, 0 tamper attempts)")
    } else if summary.lastRunCertifiedPass {
        lines.append("VERDICT: \(yellow("REVIEW REQUIRED")) (last run certified, \(summary.tamperAttempts) tamper attempt(s) logged)")
    } else {
        lines.append("VERDICT: \(red("NOT CERTIFIED")) (last run was partial or failed)")
    }
    let chain = summary.integrityOk ? "OK" : red("CORRUPTED")
    lines.append("Chain: \(chain) | Seals: \(summary.seals) | Runs: \(summary.runs) (partial: \(summary.partialRuns)) | Tamper attempts: \(summary.tamperAttempts)")
    return lines.joined(separator: "\n")
}

private func parseOptions(_ args: [String]) -> (
    projectRoot: String,
    manifest: String?,
    keyFile: String?,
    strictAst: Bool,
    asJson: Bool,
    focus: [String],
    maxChars: Int?,
    last: Int,
    extraArgs: [String],
    error: String?
) {
    var projectRoot = FileManager.default.currentDirectoryPath
    var manifest: String? = nil
    var keyFile: String? = nil
    var strictAst = false
    var asJson = false
    var focus: [String] = []
    var maxChars: Int? = nil
    var last = 20
    var extraArgs: [String] = []

    var i = 0
    while i < args.count {
        let arg = args[i]
        if arg == "--" {
            if i + 1 < args.count {
                extraArgs.append(contentsOf: args[(i + 1)...])
            }
            break
        }
        switch arg {
        case "--project-root":
            guard i + 1 < args.count else { return (projectRoot, manifest, keyFile, strictAst, asJson, focus, maxChars, last, extraArgs, "Missing value for --project-root") }
            projectRoot = args[i + 1]
            i += 2
        case "--manifest":
            guard i + 1 < args.count else { return (projectRoot, manifest, keyFile, strictAst, asJson, focus, maxChars, last, extraArgs, "Missing value for --manifest") }
            manifest = args[i + 1]
            i += 2
        case "--key-file":
            guard i + 1 < args.count else { return (projectRoot, manifest, keyFile, strictAst, asJson, focus, maxChars, last, extraArgs, "Missing value for --key-file") }
            keyFile = args[i + 1]
            i += 2
        case "--strict-ast":
            strictAst = true
            i += 1
        case "--json":
            asJson = true
            i += 1
        case "--focus":
            guard i + 1 < args.count else { return (projectRoot, manifest, keyFile, strictAst, asJson, focus, maxChars, last, extraArgs, "Missing value for --focus") }
            focus.append(args[i + 1])
            i += 2
        case "--max-chars":
            guard i + 1 < args.count, let n = Int(args[i + 1]), n > 0 else { return (projectRoot, manifest, keyFile, strictAst, asJson, focus, maxChars, last, extraArgs, "Invalid value for --max-chars") }
            maxChars = n
            i += 2
        case "--last":
            guard i + 1 < args.count, let n = Int(args[i + 1]), n >= 0 else { return (projectRoot, manifest, keyFile, strictAst, asJson, focus, maxChars, last, extraArgs, "Invalid value for --last") }
            last = n
            i += 2
        default:
            extraArgs.append(arg)
            i += 1
        }
    }

    return (projectRoot, manifest, keyFile, strictAst, asJson, focus, maxChars, last, extraArgs, nil)
}

private func runMain() -> Int32 {
    let argv = Array(CommandLine.arguments.dropFirst())
    guard let subcommand = argv.first else {
        printHelp()
        return RigProofExitCode.usageError
    }
    if subcommand == "-h" || subcommand == "--help" {
        printHelp()
        return RigProofExitCode.ok
    }
    if subcommand == "-V" || subcommand == "--version" {
        print("rigproof \(cliVersion)")
        return RigProofExitCode.ok
    }

    let rest = Array(argv.dropFirst())
    let opts = parseOptions(rest)
    if let err = opts.error {
        fputs("Error: \(err)\n", stderr)
        return RigProofExitCode.usageError
    }

    let env = ProcessInfo.processInfo.environment

    switch subcommand {
    case "init":
        let rpDir = (opts.projectRoot as NSString).appendingPathComponent(".rigproof")
        let evDir = (rpDir as NSString).appendingPathComponent("events")
        let cfgPath = (rpDir as NSString).appendingPathComponent("config.json")
        do {
            try FileManager.default.createDirectory(atPath: evDir, withIntermediateDirectories: true)
            if !FileManager.default.fileExists(atPath: cfgPath) {
                let defaultCfg = JSONValue.object([
                    "manifest_path": .string(".rigproof/manifest.json"),
                    "protected_patterns": .array(RigproofSwiftConfig.defaultProtectedPatterns.map { .string($0) }),
                    "exclude_patterns": .array(RigproofSwiftConfig.defaultExcludePatterns.map { .string($0) }),
                    "max_chars": .int(4000),
                ])
                try Data((defaultCfg.toPrettyString() + "\n").utf8).write(to: URL(fileURLWithPath: cfgPath))
            }
            if opts.asJson {
                printJSON(.object(["status": .string("INITIALIZED"), "config_path": .string(cfgPath)]))
            } else {
                print("Initialized RigProof workspace at \(rpDir)")
            }
            return RigProofExitCode.ok
        } catch {
            fputs("Error initializing .rigproof: \(error.localizedDescription)\n", stderr)
            return RigProofExitCode.usageError
        }

    case "seal":
        let cfg = RigproofSwiftConfig.load(projectRoot: opts.projectRoot)
        let manifestPath = RigProofManifestManager.resolveManifestPath(
            projectRoot: opts.projectRoot,
            manifestOpt: opts.manifest,
            config: cfg
        )
        do {
            try RigProofManifestManager.checkResealAllowed(
                projectRoot: opts.projectRoot,
                manifestPath: manifestPath,
                env: env
            )
            if opts.strictAst {
                let findings = RigProofAstGuard.inspectWorkspace(projectRoot: opts.projectRoot, config: cfg)
                if !findings.isEmpty {
                    let violations = findings.map {
                        TamperViolation(
                            code: "TAMPER_AST_VIOLATION",
                            message: "[\($0.rule)] \($0.message)",
                            path: "\($0.path):\($0.line)",
                            detail: $0.snippet
                        )
                    }
                    if opts.asJson {
                        printJSON(.object([
                            "ok": .bool(false),
                            "status": .string("AST_VIOLATIONS"),
                            "exit_code": .int(Int64(RigProofExitCode.contractFailure)),
                            "violations": .array(violations.map { $0.toJSON() }),
                        ]))
                    } else {
                        fputs("Seal aborted (--strict-ast): \(findings.count) AST violation(s) found.\n", stderr)
                    }
                    return RigProofExitCode.contractFailure
                }
            }
            let key = try RigProofManifestManager.resolveSecretKey(keyFile: opts.keyFile, env: env)
            let manifest = try RigProofManifestManager.buildManifest(
                projectRoot: opts.projectRoot,
                config: cfg,
                secretKey: key,
                env: env
            )
            let manifestSha = try RigProofManifestManager.saveManifest(manifest, to: manifestPath)
            RigProofTelemetry.appendEvent(
                projectRoot: opts.projectRoot,
                eventType: "seal",
                status: "PASSED",
                mode: "seal",
                manifestSha256: manifestSha
            )
            if opts.asJson {
                printJSON(.object([
                    "status": .string("SEALED"),
                    "exit_code": .int(0),
                    "manifest_path": .string(manifestPath),
                    "manifest_sha256": .string(manifestSha),
                    "file_count": .int(Int64(manifest.files.count)),
                    "expected_test_count": .int(Int64(manifest.expectedTestCount)),
                    "signed": .bool(manifest.hmacSha256 != nil),
                ]))
            } else {
                print("Sealed \(manifest.files.count) files and \(manifest.expectedTestCount) tests to \(manifestPath)")
            }
            return RigProofExitCode.ok
        } catch ManifestError.resealForbidden(let v) {
            RigProofTelemetry.appendEvent(
                projectRoot: opts.projectRoot,
                eventType: "seal",
                status: "TAMPER_DETECTED",
                mode: "seal",
                tamperViolations: [v]
            )
            if opts.asJson {
                printJSON(.object([
                    "status": .string("TAMPER_DETECTED"),
                    "exit_code": .int(Int64(RigProofExitCode.tamperDetected)),
                    "tamper_violations": .array([v.toJSON()]),
                ]))
            } else {
                fputs("TAMPER_DETECTED [\(v.code)]: \(v.message)\n", stderr)
            }
            return RigProofExitCode.tamperDetected
        } catch {
            fputs("Seal error: \(error.localizedDescription)\n", stderr)
            return RigProofExitCode.usageError
        }

    case "verify":
        do {
            let (result, _) = try RigProofVerifier.verifyWorkspace(
                projectRoot: opts.projectRoot,
                manifestPath: opts.manifest,
                keyFile: opts.keyFile,
                env: env,
                strictAst: opts.strictAst
            )
            let exitCode = result.ok ? RigProofExitCode.ok : RigProofExitCode.tamperDetected
            RigProofTelemetry.appendEvent(
                projectRoot: opts.projectRoot,
                eventType: "verify",
                status: result.ok ? "PASSED" : "TAMPER_DETECTED",
                mode: "verify",
                manifestSha256: result.manifestSha256,
                tamperViolations: result.violations
            )
            if opts.asJson {
                printJSON(result.toJSON())
            } else if result.ok {
                print("VERIFIED: All sealed files and manifest signatures are intact.")
            } else {
                for v in result.violations {
                    fputs("TAMPER_DETECTED [\(v.code)]: \(v.message)\n", stderr)
                }
            }
            return exitCode
        } catch {
            fputs("Verify error: \(error.localizedDescription)\n", stderr)
            return RigProofExitCode.usageError
        }

    case "run":
        do {
            let report = try RigProofExecutor.executeSealedRun(
                projectRoot: opts.projectRoot,
                options: ExecuteRunOptions(
                    manifestPath: opts.manifest,
                    keyFile: opts.keyFile,
                    focus: opts.focus,
                    extraArgs: opts.extraArgs,
                    maxChars: opts.maxChars,
                    env: env
                )
            )
            RigProofTelemetry.appendEvent(
                projectRoot: opts.projectRoot,
                eventType: "run",
                status: report.status,
                mode: report.mode,
                partialRun: report.partialRun,
                certifiedPass: report.certifiedPass,
                manifestSha256: report.manifestSha256,
                tamperViolations: report.tamperViolations,
                summary: report.summary,
                failedNodeids: report.failedNodeids
            )
            if opts.asJson {
                printJSON(report.toJSON())
            } else {
                print(formatRunHuman(report))
            }
            return report.exitCode
        } catch {
            fputs("Run error: \(error.localizedDescription)\n", stderr)
            return RigProofExitCode.usageError
        }

    case "ast-check":
        let findings = RigProofAstGuard.inspectWorkspace(projectRoot: opts.projectRoot)
        let exitCode = findings.isEmpty ? RigProofExitCode.ok : RigProofExitCode.contractFailure
        if opts.asJson {
            printJSON(.object([
                "ok": .bool(findings.isEmpty),
                "exit_code": .int(Int64(exitCode)),
                "findings": .array(findings.map { $0.toJSON() }),
            ]))
        } else if findings.isEmpty {
            print("AST check passed: 0 violations.")
        } else {
            for f in findings {
                fputs("[\(f.rule)] \(f.path):\(f.line) — \(f.message)\n", stderr)
            }
        }
        return exitCode

    case "audit":
        let summary = RigProofTelemetry.summarizeAudit(projectRoot: opts.projectRoot, last: opts.last)
        let exitCode = summary.integrityOk ? RigProofExitCode.ok : RigProofExitCode.tamperDetected
        if opts.asJson {
            printJSON(summary.toJSON())
        } else {
            print(formatAuditHuman(summary))
        }
        return exitCode

    default:
        fputs("Unknown subcommand: \(subcommand)\n", stderr)
        printHelp()
        return RigProofExitCode.usageError
    }
}

exit(runMain())
