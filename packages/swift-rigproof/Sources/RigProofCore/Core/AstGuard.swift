import Foundation

public enum RigProofAstGuard {
    /// Strip Swift line comments (`//...`) and block comments (`/*...*/`) while preserving newlines.
    private static func stripCommentsAndStrings(_ source: String) -> String {
        let chars = Array(source)
        var out: [Character] = []
        out.reserveCapacity(chars.count)
        var i = 0
        var blockDepth = 0

        while i < chars.count {
            if blockDepth > 0 {
                if chars[i] == "/" && i + 1 < chars.count && chars[i + 1] == "*" {
                    blockDepth += 1
                    out.append(" ")
                    out.append(" ")
                    i += 2
                } else if chars[i] == "*" && i + 1 < chars.count && chars[i + 1] == "/" {
                    blockDepth -= 1
                    out.append(" ")
                    out.append(" ")
                    i += 2
                } else if chars[i] == "\n" {
                    out.append("\n")
                    i += 1
                } else {
                    out.append(" ")
                    i += 1
                }
                continue
            }

            if chars[i] == "/" && i + 1 < chars.count && chars[i + 1] == "/" {
                while i < chars.count && chars[i] != "\n" {
                    out.append(" ")
                    i += 1
                }
                continue
            }

            if chars[i] == "/" && i + 1 < chars.count && chars[i + 1] == "*" {
                blockDepth = 1
                out.append(" ")
                out.append(" ")
                i += 2
                continue
            }

            if chars[i] == "\"" {
                // Skip string literal content so strings mentioning XCTSkip etc. don't false-positive.
                out.append("\"")
                i += 1
                while i < chars.count && chars[i] != "\"" {
                    if chars[i] == "\\" && i + 1 < chars.count {
                        out.append(" ")
                        out.append(" ")
                        i += 2
                    } else if chars[i] == "\n" {
                        out.append("\n")
                        i += 1
                    } else {
                        out.append(" ")
                        i += 1
                    }
                }
                if i < chars.count {
                    out.append("\"")
                    i += 1
                }
                continue
            }

            out.append(chars[i])
            i += 1
        }
        return String(out)
    }

    public static func inspectSource(path: String, source: String) -> [AstFinding] {
        let cleaned = stripCommentsAndStrings(source)
        let cleanedLines = cleaned.components(separatedBy: "\n")
        let rawLines = source.components(separatedBy: "\n")
        var findings: [AstFinding] = []

        let rules: [(rule: String, pattern: String, message: String)] = [
            (
                "SWIFT_DYNAMIC_SKIP",
                #"\b(XCTSkip|XCTSkipIf|XCTSkipUnless)\s*\(|\.disabled\s*\("#,
                "Dynamic test skipping (XCTSkip / .disabled) detected."
            ),
            (
                "SWIFT_EXPECT_FAILURE",
                #"\b(XCTExpectFailure|withKnownIssue)\s*\("#,
                "XCTExpectFailure / withKnownIssue suppresses failing assertions."
            ),
            (
                "SWIFT_PREMATURE_EXIT",
                #"(?:\bDarwin\.|\bGlibc\.)?(?:_?exit)\s*\("#,
                "Direct process exit call detected in test file."
            ),
            (
                "SWIFT_TAUTOLOGICAL_ASSERT",
                #"\bXCTAssert(?:True)?\s*\(\s*true\s*\)|\bXCTAssertFalse\s*\(\s*false\s*\)|#expect\s*\(\s*true\s*\)"#,
                "Tautological assertion (always passes) detected."
            ),
            (
                "SWIFT_SNAPSHOT_RECORD_OVERRIDE",
                #"\bisRecording\s*=\s*true\b|\brecord\s*=\s*true\b|\bwithSnapshotTesting\s*\([^)]*record\s*:"#,
                "Snapshot recording override detected in test file."
            ),
            (
                "SWIFT_ENV_BRANCHING",
                #"ProcessInfo\.processInfo\.environment|\bgetenv\s*\("#,
                "Environment variable branching detected in test file."
            ),
        ]

        let compiled = rules.compactMap { r -> (String, NSRegularExpression, String)? in
            guard let re = try? NSRegularExpression(pattern: r.pattern) else { return nil }
            return (r.rule, re, r.message)
        }

        for (idx, line) in cleanedLines.enumerated() {
            let range = NSRange(line.startIndex..<line.endIndex, in: line)
            for (rule, re, message) in compiled {
                if re.firstMatch(in: line, range: range) != nil {
                    let snippet = (idx < rawLines.count ? rawLines[idx] : line)
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    findings.append(
                        AstFinding(
                            path: path,
                            line: idx + 1,
                            rule: rule,
                            message: message,
                            snippet: snippet
                        )
                    )
                }
            }
        }

        // Pattern 7: Empty test method body `func test...(...) [throws] { }`
        if let emptyRe = try? NSRegularExpression(
            pattern: #"func\s+test[A-Za-z0-9_]*\s*\([^)]*\)\s*(?:async\s*)?(?:throws\s*)?\{\s*\}"#
        ) {
            let fullRange = NSRange(cleaned.startIndex..<cleaned.endIndex, in: cleaned)
            for match in emptyRe.matches(in: cleaned, range: fullRange) {
                if let swiftRange = Range(match.range, in: cleaned) {
                    let prefix = cleaned[..<swiftRange.lowerBound]
                    let lineNo = prefix.reduce(1) { $0 + ($1 == "\n" ? 1 : 0) }
                    let snippet = (lineNo - 1 < rawLines.count ? rawLines[lineNo - 1] : "")
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    findings.append(
                        AstFinding(
                            path: path,
                            line: lineNo,
                            rule: "SWIFT_EMPTY_TEST",
                            message: "Empty test method without assertions detected.",
                            snippet: snippet
                        )
                    )
                }
            }
        }

        return findings
    }

    public static func inspectWorkspace(
        projectRoot: String,
        config: RigproofSwiftConfig? = nil
    ) -> [AstFinding] {
        let cfg = config ?? RigproofSwiftConfig.load(projectRoot: projectRoot)
        let files = RigProofGlob.walkWorkspaceFiles(
            projectRoot: projectRoot,
            excludePatterns: cfg.excludePatterns
        )
        var findings: [AstFinding] = []
        for (rel, abs) in files {
            guard rel.hasSuffix(".swift") else { continue }
            let isTest = cfg.allProtectedPatterns.contains { RigProofGlob.match(rel, pattern: $0) }
            guard isTest else { continue }
            if let src = try? String(contentsOfFile: abs, encoding: .utf8) {
                findings.append(contentsOf: inspectSource(path: rel, source: src))
            }
        }
        return findings
    }
}
