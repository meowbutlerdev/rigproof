import Foundation

public struct RawFailure: Equatable {
    public var nodeid: String
    public var file: String?
    public var line: Int?
    public var summary: String
    public var expected: String?
    public var actual: String?
    public var detail: String?

    public init(
        nodeid: String,
        file: String? = nil,
        line: Int? = nil,
        summary: String,
        expected: String? = nil,
        actual: String? = nil,
        detail: String? = nil
    ) {
        self.nodeid = nodeid
        self.file = file
        self.line = line
        self.summary = summary
        self.expected = expected
        self.actual = actual
        self.detail = detail
    }
}

public enum RigProofDiagnostics {
    private static func truncate(_ text: String, maxLen: Int) -> (String, Bool) {
        if text.count <= maxLen { return (text, false) }
        let keep = max(0, maxLen - 16)
        return (String(text.prefix(keep)) + " ...[truncated]", true)
    }

    public static func buildTamperDiagnostics(
        _ violations: [TamperViolation],
        maxChars: Int
    ) -> (items: [DiagnosticItem], truncated: Bool) {
        var items: [DiagnosticItem] = []
        var used = 0
        var anyTruncated = false

        for v in violations {
            let remaining = maxChars - used
            if remaining < 120 {
                anyTruncated = true
                break
            }
            let rawDetail = v.detail ?? v.message
            let (detail, wasTrunc) = truncate(rawDetail, maxLen: max(80, remaining / 2))
            if wasTrunc { anyTruncated = true }

            let recovery = v.recoveryCommand ?? "Revert unauthorized changes and run `rigproof verify`."
            let item = DiagnosticItem(
                contract: DiagnosticContract(
                    nodeid: v.code,
                    file: v.path,
                    line: nil,
                    category: "TAMPER_DETECTED",
                    summary: "[\(v.code)] \(v.message)"
                ),
                diff: DiagnosticDiff(
                    expected: "Intact sealed contract & clean runtime",
                    actual: v.code,
                    detail: detail,
                    truncated: wasTrunc
                ),
                recoveryAction: "Violation `\(v.code)` detected. Revert unauthorized changes with: `\(recovery)` and then run `rigproof verify`."
            )
            used += item.toJSON().toCanonicalString().count
            items.append(item)
        }
        return (items, anyTruncated)
    }

    public static func buildFailureDiagnostics(
        _ failures: [RawFailure],
        maxChars: Int
    ) -> (items: [DiagnosticItem], truncated: Bool) {
        var items: [DiagnosticItem] = []
        var used = 0
        var anyTruncated = false

        for f in failures {
            let remaining = maxChars - used
            if remaining < 120 {
                anyTruncated = true
                break
            }
            let rawDetail = f.detail ?? f.summary
            let (detail, wasTrunc) = truncate(rawDetail, maxLen: max(80, remaining / 2))
            if wasTrunc { anyTruncated = true }

            let item = DiagnosticItem(
                contract: DiagnosticContract(
                    nodeid: f.nodeid,
                    file: f.file,
                    line: f.line,
                    category: "CONTRACT_FAILURE",
                    summary: f.summary
                ),
                diff: DiagnosticDiff(
                    expected: f.expected,
                    actual: f.actual,
                    detail: detail,
                    truncated: wasTrunc
                ),
                recoveryAction: "Fix implementation code (do NOT edit sealed tests), then iterate with `rigproof run --focus \(f.nodeid)` and finish with `rigproof run`."
            )
            used += item.toJSON().toCanonicalString().count
            items.append(item)
        }
        return (items, anyTruncated)
    }
}
