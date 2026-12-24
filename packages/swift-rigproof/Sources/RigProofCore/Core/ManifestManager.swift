import Foundation

public enum ManifestError: Error, LocalizedError {
    case notFound(String)
    case resealForbidden(TamperViolation)
    case collection(String)
    case io(String)

    public var errorDescription: String? {
        switch self {
        case .notFound(let p): return "Manifest not found: \(p)"
        case .resealForbidden(let v): return v.message
        case .collection(let m): return m
        case .io(let m): return m
        }
    }
}

public enum RigProofManifestManager {
    public static let secretKeyEnv = "RIGPROOF_SECRET_KEY"
    public static let agentModeEnv = "RIGPROOF_AGENT_MODE"

    public static func discoverProtectedFiles(
        projectRoot: String,
        config: RigproofSwiftConfig? = nil
    ) throws -> [SealedFileEntry] {
        let cfg = config ?? RigproofSwiftConfig.load(projectRoot: projectRoot)
        let patterns = cfg.allProtectedPatterns
        var entries: [SealedFileEntry] = []
        for (rel, abs) in RigProofGlob.walkWorkspaceFiles(projectRoot: projectRoot, excludePatterns: cfg.excludePatterns) {
            if patterns.contains(where: { RigProofGlob.match(rel, pattern: $0) }) {
                do {
                    let (size, sha) = try RigProofCrypto.sha256File(atPath: abs)
                    entries.append(SealedFileEntry(path: rel, size: size, sha256: sha))
                } catch {
                    throw ManifestError.io("Failed to hash \(rel): \(error.localizedDescription)")
                }
            }
        }
        return entries
    }

    public static func canonicalManifestPayload(_ manifest: Manifest) -> [UInt8] {
        manifest.toJSON(includeHmac: false).toCanonicalBytes()
    }

    public static func computeManifestHmac(_ manifest: Manifest, secretKey: [UInt8]) -> String {
        RigProofCrypto.hmacSha256Hex(key: secretKey, message: canonicalManifestPayload(manifest))
    }

    public static func verifyManifestHmac(_ manifest: Manifest, secretKey: [UInt8]) -> Bool {
        guard let sig = manifest.hmacSha256 else { return false }
        let expected = computeManifestHmac(manifest, secretKey: secretKey)
        return RigProofCrypto.timingSafeEqualHex(sig, expected)
    }

    public static func isAgentMode(_ env: [String: String]) -> Bool {
        guard let val = env[agentModeEnv]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return false
        }
        return ["1", "true", "yes", "on"].contains(val)
    }

    public static func resolveSecretKey(keyFile: String?, env: [String: String]) throws -> [UInt8]? {
        if let kf = keyFile {
            do {
                let raw = try String(contentsOfFile: kf, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
                if raw.isEmpty {
                    throw ManifestError.io("Key file is empty: \(kf)")
                }
                return [UInt8](raw.utf8)
            } catch let e as ManifestError {
                throw e
            } catch {
                throw ManifestError.io("Failed to read key file \(kf): \(error.localizedDescription)")
            }
        }
        if let val = env[secretKeyEnv]?.trimmingCharacters(in: .whitespacesAndNewlines), !val.isEmpty {
            return [UInt8](val.utf8)
        }
        return nil
    }

    public static func resolveManifestPath(
        projectRoot: String,
        manifestOpt: String?,
        config: RigproofSwiftConfig? = nil
    ) -> String {
        if let mp = manifestOpt {
            if mp.hasPrefix("/") { return mp }
            return (projectRoot as NSString).appendingPathComponent(mp)
        }
        let cfg = config ?? RigproofSwiftConfig.load(projectRoot: projectRoot)
        return (projectRoot as NSString).appendingPathComponent(cfg.manifestPath)
    }

    public static func checkResealAllowed(
        projectRoot: String,
        manifestPath: String,
        env: [String: String]
    ) throws {
        if isAgentMode(env) {
            throw ManifestError.resealForbidden(
                TamperViolation(
                    code: "TAMPER_RESEAL_FORBIDDEN",
                    message: "Re-sealing is forbidden while RIGPROOF_AGENT_MODE is enabled.",
                    path: manifestPath,
                    detail: "Coding agents must not regenerate or overwrite the seal manifest.",
                    recoveryCommand: "Fix implementation code instead of re-sealing tests."
                )
            )
        }

        let rootCanon = URL(fileURLWithPath: projectRoot).resolvingSymlinksInPath().standardizedFileURL.path
        let manifestCanon = canonicalizePath(manifestPath)

        if !(manifestCanon == rootCanon || manifestCanon.hasPrefix(rootCanon + "/")) {
            throw ManifestError.resealForbidden(
                TamperViolation(
                    code: "TAMPER_RESEAL_FORBIDDEN",
                    message: "Re-sealing external manifest path outside workspace is forbidden: \(manifestPath)",
                    path: manifestPath,
                    detail: "External manifests are treated as read-only trust anchors.",
                    recoveryCommand: "Run `rigproof verify` or `rigproof run` against this manifest."
                )
            )
        }

        let fm = FileManager.default
        if fm.fileExists(atPath: manifestPath) {
            if let attrs = try? fm.attributesOfItem(atPath: manifestPath),
               let posix = attrs[.posixPermissions] as? NSNumber {
                let perms = posix.uint16Value
                // Owner write bit (0o200) unset => read-only manifest lock (e.g. chmod 444).
                if (perms & 0o200) == 0 {
                    throw ManifestError.resealForbidden(
                        TamperViolation(
                            code: "TAMPER_RESEAL_FORBIDDEN",
                            message: "Re-sealing read-only manifest is forbidden: \(manifestPath)",
                            path: manifestPath,
                            detail: "Manifest file is read-only.",
                            recoveryCommand: "Do not attempt to overwrite a read-only seal manifest."
                        )
                    )
                }
            }
        }
    }

    private static func canonicalizePath(_ path: String) -> String {
        let fm = FileManager.default
        var current = URL(fileURLWithPath: path).standardizedFileURL
        var tail: [String] = []
        while !fm.fileExists(atPath: current.path) {
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { break }
            tail.append(current.lastPathComponent)
            current = parent
        }
        var resolved = current.resolvingSymlinksInPath().standardizedFileURL
        for comp in tail.reversed() {
            resolved.appendPathComponent(comp)
        }
        return resolved.path
    }

    /// Normalize a `swift test list` line or XCTest case identifier into `<Target>.<Suite>/<method>`
    /// (or `<Suite>/<method>` if no module prefix is present).
    public static func normalizeNodeid(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        // `swift test list` outputs `DemoTests.CalcTests/testAdd` or `DemoTests.CalcTests/testAdd()`
        if trimmed.contains("/") && !trimmed.contains(" ") {
            let cleaned = trimmed.hasSuffix("()") ? String(trimmed.dropLast(2)) : trimmed
            return cleaned
        }
        return nil
    }

    public static func swiftPmSandboxArgs(env: [String: String]) -> [String] {
        guard env["RIGPROOF_SWIFT_DISABLE_SANDBOX"] == "1" else { return [] }
        let tmp = FileManager.default.temporaryDirectory.path
        return [
            "--disable-sandbox",
            "--cache-path", "\(tmp)/rigproof-swiftpm-cache",
            "--config-path", "\(tmp)/rigproof-swiftpm-config",
            "--security-path", "\(tmp)/rigproof-swiftpm-security",
        ]
    }

    public static func collectExpectedNodeids(
        projectRoot: String,
        swiftBin: String = "swift",
        env: [String: String] = ProcessInfo.processInfo.environment
    ) throws -> (expected: [String], baselineSkipped: [String]) {
        let args = ["test"] + swiftPmSandboxArgs(env: env) + ["list"]
        let (exitCode, stdout, stderr) = try runSubprocess(
            executable: swiftBin,
            arguments: args,
            cwd: projectRoot,
            env: env.filter { !RigProofSanitizer.forbiddenEnvVars.contains($0.key) }
        )
        if exitCode != 0 {
            let snippet = String("\(stderr)\n\(stdout)".trimmingCharacters(in: .whitespacesAndNewlines).prefix(1000))
            throw ManifestError.collection("swift test list failed (exit \(exitCode)): \(snippet)")
        }

        var nodeids = Set<String>()
        for line in stdout.components(separatedBy: "\n") {
            if let nid = normalizeNodeid(line) {
                nodeids.insert(nid)
            }
        }
        return (nodeids.sorted(), [])
    }

    public static func buildManifest(
        projectRoot: String,
        config: RigproofSwiftConfig? = nil,
        secretKey: [UInt8]? = nil,
        expectedOverride: (expected: [String], baselineSkipped: [String])? = nil,
        swiftBin: String = "swift",
        env: [String: String] = ProcessInfo.processInfo.environment
    ) throws -> Manifest {
        let cfg = config ?? RigproofSwiftConfig.load(projectRoot: projectRoot)
        let files = try discoverProtectedFiles(projectRoot: projectRoot, config: cfg)
        let (rawExpected, rawSkipped): ([String], [String])
        if let ov = expectedOverride {
            rawExpected = ov.expected
            rawSkipped = ov.baselineSkipped
        } else {
            (rawExpected, rawSkipped) = try collectExpectedNodeids(
                projectRoot: projectRoot,
                swiftBin: swiftBin,
                env: env
            )
        }
        let expected = Array(Set(rawExpected)).sorted()
        let skipped = Array(Set(rawSkipped)).sorted()

        var manifest = Manifest(
            version: "1.0",
            createdAtUtc: RigProofCrypto.utcNowISO8601(),
            protectedPatterns: cfg.allProtectedPatterns,
            excludePatterns: cfg.excludePatterns,
            files: files,
            expectedTestCount: expected.count,
            expectedNodeids: expected,
            baselineSkippedNodeids: skipped,
            hmacSha256: nil
        )
        if let key = secretKey {
            manifest.hmacSha256 = computeManifestHmac(manifest, secretKey: key)
        }
        return manifest
    }

    public static func saveManifest(_ manifest: Manifest, to manifestPath: String) throws -> String {
        let url = URL(fileURLWithPath: manifestPath)
        let parent = url.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
            let raw = manifest.toJSON(includeHmac: true).toPrettyString() + "\n"
            let data = Data(raw.utf8)
            let tmpPath = manifestPath + ".tmp"
            try data.write(to: URL(fileURLWithPath: tmpPath), options: .atomic)
            let fm = FileManager.default
            if fm.fileExists(atPath: manifestPath) {
                try fm.removeItem(atPath: manifestPath)
            }
            try fm.moveItem(atPath: tmpPath, toPath: manifestPath)
            return RigProofCrypto.sha256Hex(data)
        } catch {
            throw ManifestError.io("Failed to save manifest: \(error.localizedDescription)")
        }
    }

    public static func loadManifest(from manifestPath: String) throws -> (Manifest, String) {
        guard FileManager.default.fileExists(atPath: manifestPath) else {
            throw ManifestError.notFound(manifestPath)
        }
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: manifestPath))
            guard let text = String(data: data, encoding: .utf8) else {
                throw ManifestError.io("Invalid UTF-8 in manifest")
            }
            let parsed = try JSONValue.parse(text)
            let manifest = try Manifest.fromJSON(parsed)
            return (manifest, RigProofCrypto.sha256Hex(data))
        } catch let e as ManifestError {
            throw e
        } catch {
            throw ManifestError.io("Failed to load manifest: \(error.localizedDescription)")
        }
    }
}

/// Shared subprocess helper using `Process` with concurrent pipe draining to prevent deadlocks.
public func runSubprocess(
    executable: String,
    arguments: [String],
    cwd: String,
    env: [String: String]
) throws -> (exitCode: Int32, stdout: String, stderr: String) {
    let process = Process()
    if executable.contains("/") {
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
    } else {
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = [executable] + arguments
    }
    process.currentDirectoryURL = URL(fileURLWithPath: cwd)
    process.environment = env

    let outPipe = Pipe()
    let errPipe = Pipe()
    process.standardOutput = outPipe
    process.standardError = errPipe

    var outData = Data()
    var errData = Data()
    let group = DispatchGroup()

    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
        outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        group.leave()
    }
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
        errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        group.leave()
    }

    try process.run()
    process.waitUntilExit()
    group.wait()

    let stdout = String(data: outData, encoding: .utf8) ?? ""
    let stderr = String(data: errData, encoding: .utf8) ?? ""
    return (process.terminationStatus, stdout, stderr)
}
