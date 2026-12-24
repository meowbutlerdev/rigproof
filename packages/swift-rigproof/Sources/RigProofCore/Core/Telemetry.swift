import Foundation

public enum RigProofTelemetry {
    public static func eventsDir(projectRoot: String) -> String {
        (projectRoot as NSString).appendingPathComponent(".rigproof/events")
    }

    public static func computeRecordHashJSON(_ record: JSONValue) -> String {
        guard var obj = record.asObject else {
            return RigProofCrypto.sha256Hex(record.toCanonicalBytes())
        }
        obj.removeValue(forKey: "record_sha256")
        return RigProofCrypto.sha256Hex(JSONValue.object(obj).toCanonicalBytes())
    }

    private static func listEventFiles(projectRoot: String) -> [String] {
        let dir = eventsDir(projectRoot: projectRoot)
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else {
            return []
        }
        return names
            .filter { $0.hasSuffix(".jsonl") }
            .sorted()
            .map { (dir as NSString).appendingPathComponent($0) }
    }

    private static func lastRecordHash(projectRoot: String) -> String? {
        let files = listEventFiles(projectRoot: projectRoot)
        var entries: [(ts: String, file: String, hash: String, prev: String?)] = []
        var referenced = Set<String>()

        for path in files {
            let name = (path as NSString).lastPathComponent
            guard let raw = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            for line in raw.components(separatedBy: "\n") {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty { continue }
                if let parsed = try? JSONValue.parse(trimmed),
                   let hash = parsed["record_sha256"]?.asString {
                    let prev = parsed["prev_record_sha256"]?.asString
                    if let p = prev { referenced.insert(p) }
                    let ts = parsed["timestamp_utc"]?.asString ?? ""
                    entries.append((ts: ts, file: name, hash: hash, prev: prev))
                }
            }
        }
        guard !entries.isEmpty else { return nil }
        entries.sort { ($0.ts, $0.file) < ($1.ts, $1.file) }
        if let tip = entries.last(where: { !referenced.contains($0.hash) }) {
            return tip.hash
        }
        return entries.last?.hash
    }

    public static func readGitHeadDirect(projectRoot: String) -> String? {
        var current = (projectRoot as NSString).standardizingPath
        var gitDir: String? = nil
        let fm = FileManager.default
        while true {
            let dotGit = (current as NSString).appendingPathComponent(".git")
            var isDir: ObjCBool = false
            if fm.fileExists(atPath: dotGit, isDirectory: &isDir) {
                if isDir.boolValue {
                    gitDir = dotGit
                    break
                } else if let text = try? String(contentsOfFile: dotGit, encoding: .utf8) {
                    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
                    if trimmed.hasPrefix("gitdir:") {
                        let raw = String(trimmed.dropFirst("gitdir:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                        gitDir = raw.hasPrefix("/") ? raw : (current as NSString).appendingPathComponent(raw)
                        break
                    }
                }
            }
            let parent = (current as NSString).deletingLastPathComponent
            if parent.isEmpty || parent == current { break }
            current = parent
        }
        guard let gd = gitDir else { return nil }
        let headPath = (gd as NSString).appendingPathComponent("HEAD")
        guard let rawHead = try? String(contentsOfFile: headPath, encoding: .utf8) else { return nil }
        let head = rawHead.trimmingCharacters(in: .whitespacesAndNewlines)
        if head.hasPrefix("ref:") {
            let refName = String(head.dropFirst("ref:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            let refPath = (gd as NSString).appendingPathComponent(refName)
            if let sha = try? String(contentsOfFile: refPath, encoding: .utf8) {
                let s = sha.trimmingCharacters(in: .whitespacesAndNewlines)
                return s.count >= 7 ? String(s.prefix(7)) : nil
            }
            let packedPath = (gd as NSString).appendingPathComponent("packed-refs")
            if let packed = try? String(contentsOfFile: packedPath, encoding: .utf8) {
                for line in packed.components(separatedBy: "\n") {
                    let t = line.trimmingCharacters(in: .whitespacesAndNewlines)
                    if t.isEmpty || t.hasPrefix("#") || t.hasPrefix("^") { continue }
                    let parts = t.split(whereSeparator: { $0.isWhitespace })
                    if parts.count >= 2 && String(parts[1]) == refName && parts[0].count >= 7 {
                        return String(parts[0].prefix(7))
                    }
                }
            }
            return nil
        }
        return head.count >= 7 ? String(head.prefix(7)) : nil
    }

    @discardableResult
    public static func appendEvent(
        projectRoot: String,
        eventType: String,
        status: String,
        mode: String? = nil,
        partialRun: Bool = false,
        certifiedPass: Bool = false,
        manifestSha256: String? = nil,
        tamperViolations: [TamperViolation] = [],
        summary: RunSummary = RunSummary(),
        failedNodeids: [String] = []
    ) -> String? {
        let dir = eventsDir(projectRoot: projectRoot)
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)

        let prevHash = lastRecordHash(projectRoot: projectRoot)
        let runId = RigProofCrypto.generateRunId()
        let effectiveMode = mode ?? eventType
        let gitHead = readGitHeadDirect(projectRoot: projectRoot)
        var obj: [String: JSONValue] = [
            "run_id": .string(runId),
            "timestamp_utc": .string(RigProofCrypto.utcNowISO8601()),
            "command": .string("rigproof \(eventType)"),
            "mode": .string(effectiveMode),
            "status": .string(status),
            "partial_run": .bool(partialRun),
            "certified_pass": .bool(certifiedPass),
            "tamper_violations": .array(tamperViolations.map { $0.toJSON() }),
            "summary": summary.toJSON(),
            "failed_nodeids": .array(failedNodeids.map { .string($0) }),
            "manifest_sha256": manifestSha256.map { .string($0) } ?? .null,
            "git_head": gitHead.map { .string($0) } ?? .null,
            "prev_record_sha256": prevHash.map { .string($0) } ?? .null,
        ]

        let recordHash = computeRecordHashJSON(.object(obj))
        obj["record_sha256"] = .string(recordHash)

        let filename = "\(runId).jsonl"
        let path = (dir as NSString).appendingPathComponent(filename)
        let line = JSONValue.object(obj).toCanonicalString() + "\n"
        try? Data(line.utf8).write(to: URL(fileURLWithPath: path), options: .atomic)
        return path
    }

    public static func summarizeAudit(projectRoot: String, last: Int = 20) -> AuditSummary {
        let files = listEventFiles(projectRoot: projectRoot)
        var corrupted: [String] = []
        var parsedEntries: [(ts: String, file: String, idx: Int, record: JSONValue, hash: String, prev: String?)] = []

        for path in files {
            let name = (path as NSString).lastPathComponent
            guard let raw = try? String(contentsOfFile: path, encoding: .utf8) else {
                corrupted.append(name)
                continue
            }
            var fileCorrupted = false
            var lineIdx = 0
            for line in raw.components(separatedBy: "\n") {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty { continue }
                guard let parsed = try? JSONValue.parse(trimmed),
                      let storedHash = parsed["record_sha256"]?.asString else {
                    fileCorrupted = true
                    break
                }
                let computed = computeRecordHashJSON(parsed)
                if !RigProofCrypto.timingSafeEqualHex(storedHash, computed) {
                    fileCorrupted = true
                    break
                }
                let prevVal = parsed["prev_record_sha256"]
                let prevStr: String? = (prevVal == .null) ? nil : prevVal?.asString
                let ts = parsed["timestamp_utc"]?.asString ?? ""
                parsedEntries.append((ts: ts, file: name, idx: lineIdx, record: parsed, hash: storedHash, prev: prevStr))
                lineIdx += 1
            }
            if fileCorrupted && !corrupted.contains(name) {
                corrupted.append(name)
            }
        }

        // Order chronologically by timestamp_utc (immune to same-second random run_id hex collisions).
        parsedEntries.sort { ($0.ts, $0.file, $0.idx) < ($1.ts, $1.file, $1.idx) }

        var allRecords: [JSONValue] = []
        var expectedPrev: String? = nil
        for entry in parsedEntries {
            let chainOk: Bool
            if let exp = expectedPrev {
                if let got = entry.prev, RigProofCrypto.timingSafeEqualHex(got, exp) {
                    chainOk = true
                } else {
                    chainOk = false
                }
            } else {
                chainOk = (entry.prev == nil)
            }
            if !chainOk {
                if !corrupted.contains(entry.file) {
                    corrupted.append(entry.file)
                }
                continue
            }
            expectedPrev = entry.hash
            allRecords.append(entry.record)
        }

        let window = last > 0 && allRecords.count > last
            ? Array(allRecords.suffix(last))
            : allRecords

        var seals = 0
        var runs = 0
        var partialRuns = 0
        var tamperAttempts = 0
        var lastRunCertified = false
        var lastTs: String? = nil

        for rec in window {
            let mode = rec["mode"]?.asString ?? ""
            let command = rec["command"]?.asString ?? ""
            let status = rec["status"]?.asString ?? ""
            let partial = rec["partial_run"]?.asBool ?? false
            let certified = rec["certified_pass"]?.asBool ?? false
            let tamperViolations = rec["tamper_violations"]?.asArray ?? []
            if let ts = rec["timestamp_utc"]?.asString {
                lastTs = ts
            }

            if mode == "seal" || command.contains("seal") {
                seals += 1
            } else if mode == "full" || mode == "focus" || command.contains("run") {
                runs += 1
                if partial { partialRuns += 1 }
                lastRunCertified = certified
            }
            if status == "TAMPER_DETECTED" || !tamperViolations.isEmpty {
                tamperAttempts += 1
            }
        }

        return AuditSummary(
            integrityOk: corrupted.isEmpty,
            corruptedFiles: corrupted,
            totalEvents: window.count,
            seals: seals,
            runs: runs,
            partialRuns: partialRuns,
            tamperAttempts: tamperAttempts,
            lastRunCertifiedPass: lastRunCertified,
            lastEventTimestamp: lastTs
        )
    }
}
