import Foundation

public enum RigProofExitCode {
    public static let ok: Int32 = 0
    public static let contractFailure: Int32 = 1
    public static let usageError: Int32 = 2
    public static let tamperDetected: Int32 = 10
}

public struct SealedFileEntry: Equatable {
    public var path: String
    public var size: Int
    public var sha256: String

    public init(path: String, size: Int, sha256: String) {
        self.path = path
        self.size = size
        self.sha256 = sha256
    }

    public func toJSON() -> JSONValue {
        .object([
            "path": .string(path),
            "size": .int(Int64(size)),
            "sha256": .string(sha256),
        ])
    }

    public static func fromJSON(_ value: JSONValue) -> SealedFileEntry? {
        guard
            let path = value["path"]?.asString,
            let size = value["size"]?.asInt,
            let sha256 = value["sha256"]?.asString
        else { return nil }
        return SealedFileEntry(path: path, size: size, sha256: sha256)
    }
}

public struct Manifest: Equatable {
    public var version: String
    public var createdAtUtc: String
    public var protectedPatterns: [String]
    public var excludePatterns: [String]
    public var files: [SealedFileEntry]
    public var expectedTestCount: Int
    public var expectedNodeids: [String]
    public var baselineSkippedNodeids: [String]
    public var hmacSha256: String?

    public init(
        version: String = "1.0",
        createdAtUtc: String,
        protectedPatterns: [String],
        excludePatterns: [String],
        files: [SealedFileEntry],
        expectedTestCount: Int,
        expectedNodeids: [String],
        baselineSkippedNodeids: [String],
        hmacSha256: String? = nil
    ) {
        self.version = version
        self.createdAtUtc = createdAtUtc
        self.protectedPatterns = protectedPatterns
        self.excludePatterns = excludePatterns
        self.files = files
        self.expectedTestCount = expectedTestCount
        self.expectedNodeids = expectedNodeids
        self.baselineSkippedNodeids = baselineSkippedNodeids
        self.hmacSha256 = hmacSha256
    }

    public func toJSON(includeHmac: Bool) -> JSONValue {
        var obj: [String: JSONValue] = [
            "version": .string(version),
            "created_at_utc": .string(createdAtUtc),
            "protected_patterns": .array(protectedPatterns.map { .string($0) }),
            "exclude_patterns": .array(excludePatterns.map { .string($0) }),
            "files": .array(files.map { $0.toJSON() }),
            "expected_test_count": .int(Int64(expectedTestCount)),
            "expected_nodeids": .array(expectedNodeids.map { .string($0) }),
            "baseline_skipped_nodeids": .array(baselineSkippedNodeids.map { .string($0) }),
        ]
        if includeHmac, let sig = hmacSha256 {
            obj["hmac_sha256"] = .string(sig)
        }
        return .object(obj)
    }

    public static func fromJSON(_ value: JSONValue) throws -> Manifest {
        guard
            let version = value["version"]?.asString,
            let createdAt = value["created_at_utc"]?.asString,
            let protectedArr = value["protected_patterns"]?.asArray,
            let excludeArr = value["exclude_patterns"]?.asArray,
            let filesArr = value["files"]?.asArray,
            let expectedCount = value["expected_test_count"]?.asInt,
            let expectedArr = value["expected_nodeids"]?.asArray,
            let skippedArr = value["baseline_skipped_nodeids"]?.asArray
        else {
            throw NSError(domain: "RigProofManifest", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid manifest JSON schema"])
        }
        return Manifest(
            version: version,
            createdAtUtc: createdAt,
            protectedPatterns: protectedArr.compactMap { $0.asString },
            excludePatterns: excludeArr.compactMap { $0.asString },
            files: filesArr.compactMap { SealedFileEntry.fromJSON($0) },
            expectedTestCount: expectedCount,
            expectedNodeids: expectedArr.compactMap { $0.asString },
            baselineSkippedNodeids: skippedArr.compactMap { $0.asString },
            hmacSha256: value["hmac_sha256"]?.asString
        )
    }
}

public struct TamperViolation: Equatable {
    public var code: String
    public var message: String
    public var path: String?
    public var detail: String?
    public var recoveryCommand: String?

    public init(
        code: String,
        message: String,
        path: String? = nil,
        detail: String? = nil,
        recoveryCommand: String? = nil
    ) {
        self.code = code
        self.message = message
        self.path = path
        self.detail = detail
        self.recoveryCommand = recoveryCommand
    }

    public func toJSON() -> JSONValue {
        var obj: [String: JSONValue] = [
            "code": .string(code),
            "message": .string(message),
        ]
        if let p = path { obj["path"] = .string(p) }
        if let d = detail { obj["detail"] = .string(d) }
        if let r = recoveryCommand { obj["recovery_command"] = .string(r) }
        return .object(obj)
    }
}

public struct VerificationResult: Equatable {
    public var ok: Bool
    public var manifestSha256: String?
    public var violations: [TamperViolation]

    public init(ok: Bool, manifestSha256: String?, violations: [TamperViolation]) {
        self.ok = ok
        self.manifestSha256 = manifestSha256
        self.violations = violations
    }

    public func toJSON() -> JSONValue {
        var obj: [String: JSONValue] = [
            "ok": .bool(ok),
            "violations": .array(violations.map { $0.toJSON() }),
        ]
        obj["manifest_sha256"] = manifestSha256.map { .string($0) } ?? .null
        return .object(obj)
    }
}

public struct DiagnosticContract: Equatable {
    public var nodeid: String
    public var file: String?
    public var line: Int?
    public var category: String
    public var summary: String

    public init(nodeid: String, file: String?, line: Int?, category: String, summary: String) {
        self.nodeid = nodeid
        self.file = file
        self.line = line
        self.category = category
        self.summary = summary
    }

    public func toJSON() -> JSONValue {
        .object([
            "nodeid": .string(nodeid),
            "file": file.map { .string($0) } ?? .null,
            "line": line.map { .int(Int64($0)) } ?? .null,
            "category": .string(category),
            "summary": .string(summary),
        ])
    }
}

public struct DiagnosticDiff: Equatable {
    public var expected: String?
    public var actual: String?
    public var detail: String?
    public var truncated: Bool

    public init(expected: String?, actual: String?, detail: String?, truncated: Bool = false) {
        self.expected = expected
        self.actual = actual
        self.detail = detail
        self.truncated = truncated
    }

    public func toJSON() -> JSONValue {
        .object([
            "expected": expected.map { .string($0) } ?? .null,
            "actual": actual.map { .string($0) } ?? .null,
            "detail": detail.map { .string($0) } ?? .null,
            "truncated": .bool(truncated),
        ])
    }
}

public struct DiagnosticItem: Equatable {
    public var contract: DiagnosticContract
    public var diff: DiagnosticDiff
    public var recoveryAction: String

    public init(contract: DiagnosticContract, diff: DiagnosticDiff, recoveryAction: String) {
        self.contract = contract
        self.diff = diff
        self.recoveryAction = recoveryAction
    }

    public func toJSON() -> JSONValue {
        .object([
            "contract": contract.toJSON(),
            "diff": diff.toJSON(),
            "recovery_action": .string(recoveryAction),
        ])
    }
}

public struct RunSummary: Equatable {
    public var passed: Int = 0
    public var failed: Int = 0
    public var skipped: Int = 0
    public var errors: Int = 0
    public var durationMs: Int = 0

    public init(passed: Int = 0, failed: Int = 0, skipped: Int = 0, errors: Int = 0, durationMs: Int = 0) {
        self.passed = passed
        self.failed = failed
        self.skipped = skipped
        self.errors = errors
        self.durationMs = durationMs
    }

    public func toJSON() -> JSONValue {
        .object([
            "passed": .int(Int64(passed)),
            "failed": .int(Int64(failed)),
            "skipped": .int(Int64(skipped)),
            "errors": .int(Int64(errors)),
            "duration_ms": .int(Int64(durationMs)),
        ])
    }
}

public struct RunReport: Equatable {
    public var runId: String
    public var timestampUtc: String
    public var mode: String
    public var partialRun: Bool
    public var certifiedPass: Bool
    public var status: String
    public var exitCode: Int32
    public var summary: RunSummary
    public var failedNodeids: [String]
    public var tamperViolations: [TamperViolation]
    public var diagnostics: [DiagnosticItem]
    public var diagnosticsTruncated: Bool
    public var manifestSha256: String?
    public var notice: String?

    public func toJSON() -> JSONValue {
        var obj: [String: JSONValue] = [
            "run_id": .string(runId),
            "timestamp_utc": .string(timestampUtc),
            "mode": .string(mode),
            "partial_run": .bool(partialRun),
            "certified_pass": .bool(certifiedPass),
            "status": .string(status),
            "exit_code": .int(Int64(exitCode)),
            "summary": summary.toJSON(),
            "failed_nodeids": .array(failedNodeids.map { .string($0) }),
            "tamper_violations": .array(tamperViolations.map { $0.toJSON() }),
            "diagnostics": .array(diagnostics.map { $0.toJSON() }),
            "diagnostics_truncated": .bool(diagnosticsTruncated),
            "manifest_sha256": manifestSha256.map { .string($0) } ?? .null,
        ]
        if let n = notice {
            obj["notice"] = .string(n)
        }
        return .object(obj)
    }
}

public struct AstFinding: Equatable {
    public var path: String
    public var line: Int
    public var rule: String
    public var message: String
    public var snippet: String

    public init(path: String, line: Int, rule: String, message: String, snippet: String) {
        self.path = path
        self.line = line
        self.rule = rule
        self.message = message
        self.snippet = snippet
    }

    public func toJSON() -> JSONValue {
        .object([
            "path": .string(path),
            "line": .int(Int64(line)),
            "rule": .string(rule),
            "message": .string(message),
            "snippet": .string(snippet),
        ])
    }
}

public struct AuditSummary: Equatable {
    public var integrityOk: Bool
    public var corruptedFiles: [String]
    public var totalEvents: Int
    public var seals: Int
    public var runs: Int
    public var partialRuns: Int
    public var tamperAttempts: Int
    public var lastRunCertifiedPass: Bool
    public var lastEventTimestamp: String?

    public func toJSON() -> JSONValue {
        .object([
            "integrity_ok": .bool(integrityOk),
            "corrupted_files": .array(corruptedFiles.map { .string($0) }),
            "total_events": .int(Int64(totalEvents)),
            "seals": .int(Int64(seals)),
            "runs": .int(Int64(runs)),
            "partial_runs": .int(Int64(partialRuns)),
            "tamper_attempts": .int(Int64(tamperAttempts)),
            "last_run_certified_pass": .bool(lastRunCertifiedPass),
            "last_event_timestamp": lastEventTimestamp.map { .string($0) } ?? .null,
        ])
    }
}
