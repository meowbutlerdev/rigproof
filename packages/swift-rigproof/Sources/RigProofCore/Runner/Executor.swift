import Foundation

public struct ExecuteRunOptions {
    public var manifestPath: String?
    public var keyFile: String?
    public var focus: [String]
    public var extraArgs: [String]
    public var maxChars: Int?
    public var env: [String: String]
    public var config: RigproofSwiftConfig?
    public var swiftBin: String

    public init(
        manifestPath: String? = nil,
        keyFile: String? = nil,
        focus: [String] = [],
        extraArgs: [String] = [],
        maxChars: Int? = nil,
        env: [String: String] = ProcessInfo.processInfo.environment,
        config: RigproofSwiftConfig? = nil,
        swiftBin: String = "swift"
    ) {
        self.manifestPath = manifestPath
        self.keyFile = keyFile
        self.focus = focus
        self.extraArgs = extraArgs
        self.maxChars = maxChars
        self.env = env
        self.config = config
        self.swiftBin = swiftBin
    }
}

struct ParsedSwiftTestRun {
    var passed: [String]
    var failed: [String]
    var skipped: [String]
    var rawFailures: [RawFailure]
    var prematureExit: Bool
    var prematureDetail: String?
}

public enum RigProofExecutor {
    /// Normalize an XCTest case identifier from `Test Case '...'`:
    /// - macOS: `-[DemoTests.CalcTests testAdd]` -> `DemoTests.CalcTests/testAdd`
    /// - Linux: `CalcTests.testAdd` -> matched against `expectedNodeids` if a `<Module>.CalcTests/testAdd` exists, else `CalcTests/testAdd`
    static func normalizeXCTestCase(_ raw: String, expectedNodeids: [String]) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("-[") && trimmed.hasSuffix("]") {
            let inner = String(trimmed.dropFirst(2).dropLast(1))
            let parts = inner.split(separator: " ", maxSplits: 1)
            if parts.count == 2 {
                return "\(parts[0])/\(parts[1])"
            }
        }
        if let dotIdx = trimmed.lastIndex(of: ".") {
            let suite = String(trimmed[..<dotIdx])
            let method = String(trimmed[trimmed.index(after: dotIdx)...])
            let candidate = "\(suite)/\(method)"
            if expectedNodeids.contains(candidate) {
                return candidate
            }
            if let match = expectedNodeids.first(where: { $0.hasSuffix(".\(candidate)") }) {
                return match
            }
            return candidate
        }
        return trimmed
    }

    /// Resolve a Swift Testing test function name (e.g. `testAdd()` or `testAdd`) to its canonical nodeid.
    static func resolveSwiftTestingName(_ raw: String, currentSuite: String?, expectedNodeids: [String]) -> String {
        var name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.hasPrefix("\"") && name.hasSuffix("\"") && name.count >= 2 {
            name = String(name.dropFirst().dropLast())
        }
        if name.hasSuffix("()") {
            name = String(name.dropLast(2))
        }
        if let suite = currentSuite {
            let withSuite = "\(suite)/\(name)"
            if expectedNodeids.contains(withSuite) { return withSuite }
            if let match = expectedNodeids.first(where: { $0.hasSuffix(".\(withSuite)") }) {
                return match
            }
        }
        if let match = expectedNodeids.first(where: { $0.hasSuffix("/\(name)") }) {
            return match
        }
        if let suite = currentSuite {
            return "\(suite)/\(name)"
        }
        return name
    }

    static func parseSwiftTestOutput(
        stdout: String,
        stderr: String,
        expectedNodeids: [String]
    ) -> ParsedSwiftTestRun {
        let combined = "\(stdout)\n\(stderr)"
        var passed = Set<String>()
        var failed = Set<String>()
        var skipped = Set<String>()
        var startedCases = Set<String>()
        var finishedCases = Set<String>()
        var rawFailures: [RawFailure] = []
        var sawCompletionSummary = false
        var currentSuite: String? = nil

        // XCTest patterns
        let xcCaseRegex = try? NSRegularExpression(
            pattern: #"Test Case '([^']+)' (started|passed|failed|skipped)"#
        )
        let xcExecutedRegex = try? NSRegularExpression(
            pattern: #"Executed \d+ tests?, with \d+ failures?"#
        )

        // Swift Testing patterns
        let stSuiteRegex = try? NSRegularExpression(
            pattern: #"Suite (?:"([^"]+)"|([A-Za-z0-9_.\-]+)) started\."#
        )
        let stTestRegex = try? NSRegularExpression(
            pattern: #"Test (?:"([^"]+)"|([A-Za-z0-9_]+\(\))) (started|passed|failed|skipped)"#
        )
        let stSummaryRegex = try? NSRegularExpression(
            pattern: #"Test run with \d+ tests?(?: in \d+ suites?)? (?:passed|failed)"#
        )

        for line in combined.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }

            let range = NSRange(trimmed.startIndex..<trimmed.endIndex, in: trimmed)

            if let re = xcExecutedRegex, re.firstMatch(in: trimmed, range: range) != nil {
                sawCompletionSummary = true
                continue
            }
            if let re = stSummaryRegex, re.firstMatch(in: trimmed, range: range) != nil {
                sawCompletionSummary = true
                continue
            }

            if let re = stSuiteRegex, let match = re.firstMatch(in: trimmed, range: range) {
                for idx in 1...2 {
                    if let r = Range(match.range(at: idx), in: trimmed) {
                        currentSuite = String(trimmed[r])
                        break
                    }
                }
                continue
            }

            if let re = xcCaseRegex, let match = re.firstMatch(in: trimmed, range: range) {
                if let nameRange = Range(match.range(at: 1), in: trimmed),
                   let stateRange = Range(match.range(at: 2), in: trimmed) {
                    let rawName = String(trimmed[nameRange])
                    let state = String(trimmed[stateRange])
                    let nodeid = normalizeXCTestCase(rawName, expectedNodeids: expectedNodeids)
                    recordTestState(
                        nodeid: nodeid,
                        state: state,
                        startedCases: &startedCases,
                        finishedCases: &finishedCases,
                        passed: &passed,
                        failed: &failed,
                        skipped: &skipped,
                        rawFailures: &rawFailures
                    )
                }
                continue
            }

            if let re = stTestRegex, let match = re.firstMatch(in: trimmed, range: range) {
                var rawName: String? = nil
                for idx in 1...2 {
                    if let r = Range(match.range(at: idx), in: trimmed) {
                        rawName = String(trimmed[r])
                        break
                    }
                }
                if let name = rawName, let stateRange = Range(match.range(at: 3), in: trimmed) {
                    let state = String(trimmed[stateRange])
                    let nodeid = resolveSwiftTestingName(name, currentSuite: currentSuite, expectedNodeids: expectedNodeids)
                    recordTestState(
                        nodeid: nodeid,
                        state: state,
                        startedCases: &startedCases,
                        finishedCases: &finishedCases,
                        passed: &passed,
                        failed: &failed,
                        skipped: &skipped,
                        rawFailures: &rawFailures
                    )
                }
            }
        }

        let unfinished = startedCases.subtracting(finishedCases).sorted()
        var prematureExit = false
        var prematureDetail: String? = nil

        if !unfinished.isEmpty {
            prematureExit = true
            prematureDetail = "Test case(s) started without finishing (possible exit(0)/_exit(0)): \(unfinished.joined(separator: ", "))"
        } else if !startedCases.isEmpty && !sawCompletionSummary {
            prematureExit = true
            prematureDetail = "Test runner exited without emitting completion summary."
        }

        return ParsedSwiftTestRun(
            passed: passed.sorted(),
            failed: failed.sorted(),
            skipped: skipped.sorted(),
            rawFailures: rawFailures,
            prematureExit: prematureExit,
            prematureDetail: prematureDetail
        )
    }

    private static func recordTestState(
        nodeid: String,
        state: String,
        startedCases: inout Set<String>,
        finishedCases: inout Set<String>,
        passed: inout Set<String>,
        failed: inout Set<String>,
        skipped: inout Set<String>,
        rawFailures: inout [RawFailure]
    ) {
        switch state {
        case "started":
            startedCases.insert(nodeid)
        case "passed":
            finishedCases.insert(nodeid)
            passed.insert(nodeid)
        case "failed":
            finishedCases.insert(nodeid)
            failed.insert(nodeid)
            rawFailures.append(
                RawFailure(
                    nodeid: nodeid,
                    summary: "Test `\(nodeid)` failed"
                )
            )
        case "skipped":
            finishedCases.insert(nodeid)
            skipped.insert(nodeid)
        default:
            break
        }
    }

    /// Parse SwiftPM `--xunit-output` XML so Swift Testing `@Test("custom display name")` cases
    /// resolve reliably to their canonical `<Module>.<Suite>/<func>` nodeids.
    static func parseXUnitXML(_ xml: String, expectedNodeids: [String]) -> ParsedSwiftTestRun? {
        let casePattern = #"<testcase\b([^>]*?)(?:/>|>(.*?)</testcase>)"#
        let attrPattern = #"([a-zA-Z0-9_:-]+)="([^"]*)""#
        guard let caseRe = try? NSRegularExpression(pattern: casePattern, options: [.dotMatchesLineSeparators]),
              let attrRe = try? NSRegularExpression(pattern: attrPattern) else {
            return nil
        }

        var passed = Set<String>()
        var failed = Set<String>()
        var skipped = Set<String>()
        var rawFailures: [RawFailure] = []
        var matchedAny = false

        let fullRange = NSRange(xml.startIndex..<xml.endIndex, in: xml)
        for match in caseRe.matches(in: xml, range: fullRange) {
            guard let attrRange = Range(match.range(at: 1), in: xml) else { continue }
            let attrText = String(xml[attrRange])
            var attrs: [String: String] = [:]
            let aRange = NSRange(attrText.startIndex..<attrText.endIndex, in: attrText)
            for am in attrRe.matches(in: attrText, range: aRange) {
                if let kr = Range(am.range(at: 1), in: attrText),
                   let vr = Range(am.range(at: 2), in: attrText) {
                    attrs[String(attrText[kr])] = String(attrText[vr])
                }
            }
            guard let rawName = attrs["name"], !rawName.isEmpty else { continue }
            matchedAny = true

            var method = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
            if method.hasSuffix("()") {
                method = String(method.dropLast(2))
            }
            let className = (attrs["classname"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let candidate = className.isEmpty ? method : "\(className)/\(method)"
            let nodeid: String
            if expectedNodeids.contains(candidate) {
                nodeid = candidate
            } else if let m = expectedNodeids.first(where: { $0.hasSuffix(".\(candidate)") }) {
                nodeid = m
            } else if className.isEmpty, let m = expectedNodeids.first(where: { $0.hasSuffix("/\(method)") }) {
                nodeid = m
            } else {
                nodeid = candidate
            }

            let body: String
            if match.range(at: 2).location != NSNotFound, let bodyRange = Range(match.range(at: 2), in: xml) {
                body = String(xml[bodyRange])
            } else {
                body = ""
            }

            if body.contains("<failure") || body.contains("<error") {
                failed.insert(nodeid)
                rawFailures.append(RawFailure(nodeid: nodeid, summary: "Test `\(nodeid)` failed"))
            } else if body.contains("<skipped") {
                skipped.insert(nodeid)
            } else {
                passed.insert(nodeid)
            }
        }

        guard matchedAny else { return nil }
        return ParsedSwiftTestRun(
            passed: passed.sorted(),
            failed: failed.sorted(),
            skipped: skipped.sorted(),
            rawFailures: rawFailures,
            prematureExit: false,
            prematureDetail: nil
        )
    }

    /// Merge all `.xml` files written under a dedicated `--xunit-output` directory.
    /// Under Xcode, SwiftPM may emit separate XML files for XCTest (`results.xml`) and
    /// Swift Testing (`results-swift-testing.xml`).
    static func parseXUnitDirectory(_ dirPath: String, expectedNodeids: [String]) -> ParsedSwiftTestRun? {
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: dirPath) else {
            return nil
        }
        let xmlFiles = entries.filter { $0.hasSuffix(".xml") }.sorted()
        guard !xmlFiles.isEmpty else { return nil }

        var passed = Set<String>()
        var failed = Set<String>()
        var skipped = Set<String>()
        var rawFailures: [RawFailure] = []
        var matchedAny = false

        for file in xmlFiles {
            let fullPath = (dirPath as NSString).appendingPathComponent(file)
            guard let xml = try? String(contentsOfFile: fullPath, encoding: .utf8),
                  let one = parseXUnitXML(xml, expectedNodeids: expectedNodeids) else {
                continue
            }
            matchedAny = true
            passed.formUnion(one.passed)
            failed.formUnion(one.failed)
            skipped.formUnion(one.skipped)
            rawFailures.append(contentsOf: one.rawFailures)
        }

        guard matchedAny else { return nil }
        return ParsedSwiftTestRun(
            passed: passed.sorted(),
            failed: failed.sorted(),
            skipped: skipped.sorted(),
            rawFailures: rawFailures,
            prematureExit: false,
            prematureDetail: nil
        )
    }

    public static func executeSealedRun(
        projectRoot: String,
        options: ExecuteRunOptions = ExecuteRunOptions()
    ) throws -> RunReport {
        let started = Date()
        let runId = RigProofCrypto.generateRunId()
        let timestampUtc = RigProofCrypto.utcNowISO8601()
        let cfg = options.config ?? RigproofSwiftConfig.load(projectRoot: projectRoot)
        let maxChars = options.maxChars ?? cfg.maxChars
        let partialRun = !options.focus.isEmpty
        let mode = partialRun ? "focus" : "full"

        // 1. Sanitize flags & environment variables.
        let flagViolations = RigProofSanitizer.validateExtraArgs(options.extraArgs)
        let (sanitizedEnv, envViolations) = RigProofSanitizer.sanitizeEnvironment(options.env)

        // 2. Pre-run manifest, HMAC, SHA-256, and untracked hook verification.
        let (verification, manifestOpt) = try RigProofVerifier.verifyWorkspace(
            projectRoot: projectRoot,
            manifestPath: options.manifestPath,
            keyFile: options.keyFile,
            env: options.env,
            config: cfg,
            strictAst: false
        )

        var preViolations: [TamperViolation] = []
        preViolations.append(contentsOf: flagViolations)
        preViolations.append(contentsOf: envViolations)
        preViolations.append(contentsOf: verification.violations)

        if !preViolations.isEmpty || manifestOpt == nil {
            let (items, truncated) = RigProofDiagnostics.buildTamperDiagnostics(preViolations, maxChars: maxChars)
            return RunReport(
                runId: runId,
                timestampUtc: timestampUtc,
                mode: mode,
                partialRun: partialRun,
                certifiedPass: false,
                status: "TAMPER_DETECTED",
                exitCode: RigProofExitCode.tamperDetected,
                summary: RunSummary(durationMs: Int(Date().timeIntervalSince(started) * 1000)),
                failedNodeids: [],
                tamperViolations: preViolations,
                diagnostics: items,
                diagnosticsTruncated: truncated,
                manifestSha256: verification.manifestSha256,
                notice: nil
            )
        }

        let manifest = manifestOpt!

        // 3. Launch isolated `swift test` subprocess with a dedicated `--xunit-output` directory
        // so both single-runner XML and Xcode dual-runner (XCTest + Swift Testing) XMLs are captured.
        let xunitDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("rigproof-xunit-\(runId)")
            .path
        try? FileManager.default.createDirectory(atPath: xunitDir, withIntermediateDirectories: true)
        let xunitPath = (xunitDir as NSString).appendingPathComponent("results.xml")
        defer { try? FileManager.default.removeItem(atPath: xunitDir) }

        var args = ["test"] + RigProofManifestManager.swiftPmSandboxArgs(env: sanitizedEnv)
        args.append(contentsOf: ["--xunit-output", xunitPath])
        args.append(contentsOf: options.extraArgs)
        if !options.focus.isEmpty {
            for f in options.focus {
                args.append("--filter")
                args.append(f)
            }
        }

        let (exitStatus, stdout, stderr) = try runSubprocess(
            executable: options.swiftBin,
            arguments: args,
            cwd: projectRoot,
            env: sanitizedEnv
        )

        var runtimeViolations: [TamperViolation] = []

        // 4. Parse XCTest / Swift Testing output & verify completion proof.
        var parsed = parseSwiftTestOutput(
            stdout: stdout,
            stderr: stderr,
            expectedNodeids: manifest.expectedNodeids
        )
        if !parsed.prematureExit,
           let xunitParsed = parseXUnitDirectory(xunitDir, expectedNodeids: manifest.expectedNodeids) {
            let expectedSet = Set(manifest.expectedNodeids)
            var mergedPassed = Set(xunitParsed.passed)
            var mergedFailed = Set(xunitParsed.failed)
            var mergedSkipped = Set(xunitParsed.skipped)
            // Preserve any canonical expected nodeids from stdout if one runner omitted XML.
            for n in parsed.passed where expectedSet.contains(n) { mergedPassed.insert(n) }
            for n in parsed.failed where expectedSet.contains(n) { mergedFailed.insert(n) }
            for n in parsed.skipped where expectedSet.contains(n) { mergedSkipped.insert(n) }
            parsed.passed = mergedPassed.sorted()
            parsed.failed = mergedFailed.sorted()
            parsed.skipped = mergedSkipped.sorted()
            if parsed.rawFailures.isEmpty {
                parsed.rawFailures = xunitParsed.rawFailures
            }
        }
        if parsed.prematureExit {
            runtimeViolations.append(
                TamperViolation(
                    code: "TAMPER_PREMATURE_EXIT",
                    message: "Test process terminated prematurely without an XCTest completion summary.",
                    detail: parsed.prematureDetail,
                    recoveryCommand: "Remove any exit(0)/_exit(0)/abort() calls in code or tests and re-run `rigproof run`."
                )
            )
        }

        // 5. Post-run SHA-256 & untracked hook re-verification.
        runtimeViolations.append(
            contentsOf: RigProofVerifier.verifySealedFiles(
                projectRoot: projectRoot,
                manifest: manifest,
                isPostRun: true
            )
        )

        // 6. Full-run completeness check against manifest.expectedNodeids.
        if !partialRun && !parsed.prematureExit {
            let executed = Set(parsed.passed + parsed.failed + parsed.skipped)
            let missing = manifest.expectedNodeids.filter { !executed.contains($0) }
            if !missing.isEmpty {
                let preview = missing.prefix(5).joined(separator: ", ")
                let more = missing.count > 5 ? " (+\(missing.count - 5) more)" : ""
                runtimeViolations.append(
                    TamperViolation(
                        code: "TAMPER_MISSING_TESTS",
                        message: "\(missing.count) expected sealed test(s) did not execute.",
                        detail: "Missing nodeids: \(preview)\(more)",
                        recoveryCommand: "Run full `rigproof run` without filtering or dropping tests."
                    )
                )
            }
        }

        // 7. Unexpected skipped test detection.
        let baselineSkips = Set(manifest.baselineSkippedNodeids)
        let unexpectedSkips = parsed.skipped.filter { !baselineSkips.contains($0) }
        if !unexpectedSkips.isEmpty {
            let preview = unexpectedSkips.prefix(5).joined(separator: ", ")
            let more = unexpectedSkips.count > 5 ? " (+\(unexpectedSkips.count - 5) more)" : ""
            runtimeViolations.append(
                TamperViolation(
                    code: "TAMPER_UNEXPECTED_SKIP",
                    message: "Unexpected skipped test detected on \(unexpectedSkips.count) test(s).",
                    detail: "Skipped nodeids not in baseline: \(preview)\(more)",
                    recoveryCommand: "Remove unauthorized XCTSkip/.disabled calls and re-run `rigproof run`."
                )
            )
        }

        let summary = RunSummary(
            passed: parsed.passed.count,
            failed: parsed.failed.count,
            skipped: parsed.skipped.count,
            errors: 0,
            durationMs: Int(Date().timeIntervalSince(started) * 1000)
        )

        if !runtimeViolations.isEmpty {
            let (items, truncated) = RigProofDiagnostics.buildTamperDiagnostics(runtimeViolations, maxChars: maxChars)
            return RunReport(
                runId: runId,
                timestampUtc: timestampUtc,
                mode: mode,
                partialRun: partialRun,
                certifiedPass: false,
                status: "TAMPER_DETECTED",
                exitCode: RigProofExitCode.tamperDetected,
                summary: summary,
                failedNodeids: parsed.failed,
                tamperViolations: runtimeViolations,
                diagnostics: items,
                diagnosticsTruncated: truncated,
                manifestSha256: verification.manifestSha256,
                notice: nil
            )
        }

        if !parsed.failed.isEmpty || exitStatus != 0 {
            var rawFailures = parsed.rawFailures
            if rawFailures.isEmpty && exitStatus != 0 {
                let snippet = String("\(stdout)\n\(stderr)".trimmingCharacters(in: .whitespacesAndNewlines).prefix(2000))
                rawFailures.append(
                    RawFailure(
                        nodeid: options.focus.first ?? "<swift-test>",
                        summary: "swift test exited with code \(exitStatus)",
                        detail: snippet
                    )
                )
            }
            let (items, truncated) = RigProofDiagnostics.buildFailureDiagnostics(rawFailures, maxChars: maxChars)
            return RunReport(
                runId: runId,
                timestampUtc: timestampUtc,
                mode: mode,
                partialRun: partialRun,
                certifiedPass: false,
                status: "FAILED",
                exitCode: RigProofExitCode.contractFailure,
                summary: summary,
                failedNodeids: parsed.failed,
                tamperViolations: [],
                diagnostics: items,
                diagnosticsTruncated: truncated,
                manifestSha256: verification.manifestSha256,
                notice: partialRun
                    ? "Partial --focus run failed. Fix implementation code, re-test with --focus, then run full `rigproof run`."
                    : nil
            )
        }

        return RunReport(
            runId: runId,
            timestampUtc: timestampUtc,
            mode: mode,
            partialRun: partialRun,
            certifiedPass: !partialRun,
            status: "PASSED",
            exitCode: RigProofExitCode.ok,
            summary: summary,
            failedNodeids: [],
            tamperViolations: [],
            diagnostics: [],
            diagnosticsTruncated: false,
            manifestSha256: verification.manifestSha256,
            notice: partialRun
                ? "Partial --focus run passed (partial_run=true, NOT a certified full pass). Run full `rigproof run` for final verification."
                : nil
        )
    }
}
