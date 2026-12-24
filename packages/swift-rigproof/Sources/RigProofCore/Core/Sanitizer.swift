import Foundation

public enum RigProofSanitizer {
    public static let forbiddenFlags: Set<String> = [
        "--filter",
        "--skip",
        "--skip-build",
        "--disable-xctest",
        "--disable-swift-testing",
        "--scratch-path",
        "-Xswiftc",
        "-Xcc",
        "-Xcxx",
        "-Xlinker",
    ]

    public static let forbiddenEnvVars: Set<String> = [
        "SWIFT_FLAGS",
        "OTHER_SWIFT_FLAGS",
        "SNAPSHOT_RECORDING",
        "RECORD_SNAPSHOTS",
        "IS_RECORDING",
        "DYLD_INSERT_LIBRARIES",
        "LD_PRELOAD",
        "RIGPROOF_BYPASS",
    ]

    public static func validateExtraArgs(_ args: [String]) -> [TamperViolation] {
        var violations: [TamperViolation] = []
        for arg in args {
            let trimmed = arg.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            let key = trimmed.split(separator: "=", maxSplits: 1).first.map(String.init) ?? trimmed
            if forbiddenFlags.contains(key) {
                violations.append(
                    TamperViolation(
                        code: "TAMPER_FORBIDDEN_FLAG",
                        message: "Forbidden swift test flag detected: \(trimmed)",
                        detail: "Flag `\(key)` can filter tests, inject compiler defines, or bypass verification.",
                        recoveryCommand: "Remove `\(key)` and run `rigproof run` (or `rigproof run --focus <nodeid>` for non-certified debugging)."
                    )
                )
            }
        }
        return violations
    }

    public static func sanitizeEnvironment(
        _ env: [String: String]
    ) -> (sanitized: [String: String], violations: [TamperViolation]) {
        var sanitized: [String: String] = [:]
        var violations: [TamperViolation] = []

        for key in env.keys.sorted() {
            let value = env[key] ?? ""
            if forbiddenEnvVars.contains(key) && !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                violations.append(
                    TamperViolation(
                        code: "TAMPER_FORBIDDEN_ENV",
                        message: "Forbidden environment variable detected: \(key)",
                        detail: "Environment variable `\(key)` can alter compilation, snapshot recording, or dynamic linking.",
                        recoveryCommand: "Unset `\(key)` and re-run `rigproof run`."
                    )
                )
            } else {
                sanitized[key] = value
            }
        }
        return (sanitized, violations)
    }
}
