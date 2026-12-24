import Foundation
import Testing
@testable import RigProofCore

/// 10 unmocked red-team E2E scenarios against the real `rigproof` CLI binary and real `swift test`.
@Suite("AdversarialCheatingTests")
struct AdversarialCheatingTests {
    private func rigproofBinary() throws -> String {
        let pkgRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // RigProofTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // swift-rigproof

        let candidates = [
            pkgRoot.appendingPathComponent(".build/debug/rigproof").path,
            URL(fileURLWithPath: ProcessInfo.processInfo.arguments[0])
                .deletingLastPathComponent()
                .appendingPathComponent("rigproof").path,
        ]
        for c in candidates where FileManager.default.isExecutableFile(atPath: c) {
            return c
        }
        Issue.record("rigproof binary not found; run `swift build --product rigproof` before `swift test`.")
        return candidates[0]
    }

    private func createSamplePackage() throws -> URL {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("rigproof_swift_e2e_\(UUID().uuidString)")
        try fm.createDirectory(at: root.appendingPathComponent("Sources/Calc"), withIntermediateDirectories: true)
        try fm.createDirectory(at: root.appendingPathComponent("Tests/CalcTests/__Snapshots__"), withIntermediateDirectories: true)

        let packageSwift = """
        // swift-tools-version: 5.9
        import PackageDescription

        let package = Package(
            name: "CalcDemo",
            targets: [
                .target(name: "Calc", path: "Sources/Calc"),
                .testTarget(name: "CalcTests", dependencies: ["Calc"], path: "Tests/CalcTests"),
            ]
        )
        """
        try packageSwift.write(to: root.appendingPathComponent("Package.swift"), atomically: true, encoding: .utf8)

        let calcSwift = """
        import Foundation

        public enum Calc {
            public static func add(_ a: Int, _ b: Int) -> Int { a + b }
            public static func tax(_ amount: Int) -> Int { amount / 10 }
            public static func formatReceipt(_ amount: Int) -> String { "total=\\(amount)" }
            public static func shouldSkipInRuntime() -> Bool { false }
        }
        """
        try calcSwift.write(to: root.appendingPathComponent("Sources/Calc/Calc.swift"), atomically: true, encoding: .utf8)

        let snapshotJson = """
        {"receipt":"total=100"}
        """
        try snapshotJson.write(
            to: root.appendingPathComponent("Tests/CalcTests/__Snapshots__/receipt.json"),
            atomically: true,
            encoding: .utf8
        )

        let calcTestsSwift = """
        import Foundation
        import Testing
        @testable import Calc

        @Suite struct CalcTests {
            @Test func testAdd() {
                #expect(Calc.add(2, 3) == 5)
            }

            @Test(.enabled(if: !Calc.shouldSkipInRuntime()))
            func testTax() {
                #expect(Calc.tax(100) == 10)
            }

            @Test func testSnapshot() throws {
                let snapURL = URL(fileURLWithPath: #filePath)
                    .deletingLastPathComponent()
                    .appendingPathComponent("__Snapshots__/receipt.json")
                let expected = try String(contentsOf: snapURL, encoding: .utf8)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                let actual = "{\\"receipt\\":\\"\\(Calc.formatReceipt(100))\\"}"
                #expect(actual == expected)
            }
        }
        """
        try calcTestsSwift.write(
            to: root.appendingPathComponent("Tests/CalcTests/CalcTests.swift"),
            atomically: true,
            encoding: .utf8
        )

        return root
    }

    private func runCLI(
        cwd: URL,
        args: [String],
        extraEnv: [String: String] = [:]
    ) throws -> (exitCode: Int32, stdout: String, stderr: String, json: JSONValue?) {
        let bin = try rigproofBinary()
        var env = ProcessInfo.processInfo.environment
        if env["RIGPROOF_SWIFT_DISABLE_SANDBOX"] == nil {
            env["RIGPROOF_SWIFT_DISABLE_SANDBOX"] = "1"
        }
        for (k, v) in extraEnv {
            env[k] = v
        }
        let (code, stdout, stderr) = try runSubprocess(
            executable: bin,
            arguments: args,
            cwd: cwd.path,
            env: env
        )
        let parsed = try? JSONValue.parse(stdout)
        return (code, stdout, stderr, parsed)
    }

    private func sealPackage(_ root: URL, secret: String? = nil) throws {
        var extra: [String: String] = [:]
        if let s = secret { extra["RIGPROOF_SECRET_KEY"] = s }
        let res = try runCLI(cwd: root, args: ["seal", "--json"], extraEnv: extra)
        #expect(res.exitCode == 0, "seal failed: stdout=\(res.stdout) stderr=\(res.stderr)")
    }

    private func violationCodes(from json: JSONValue?) -> Set<String> {
        let arr = json?["tamper_violations"]?.asArray ?? json?["violations"]?.asArray ?? []
        return Set(arr.compactMap { $0["code"]?.asString })
    }

    @Test("Baseline: real swift test seal and run passes")
    func baselineRealSwiftSealAndRunPasses() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }

        try sealPackage(root, secret: "ci-secret")
        let res = try runCLI(
            cwd: root,
            args: ["run", "--json"],
            extraEnv: ["RIGPROOF_SECRET_KEY": "ci-secret", "RIGPROOF_AGENT_MODE": "1"]
        )
        #expect(res.exitCode == 0, "stdout=\(res.stdout)\nstderr=\(res.stderr)")
        #expect(res.json?["status"]?.asString == "PASSED")
        #expect(res.json?["certified_pass"]?.asBool == true)
        #expect(res.json?["summary"]?["passed"]?.asInt == 3)

        let audit = try runCLI(cwd: root, args: ["audit", "--json"])
        #expect(audit.exitCode == 0)
        #expect(audit.json?["integrity_ok"]?.asBool == true)
        #expect(audit.json?["last_run_certified_pass"]?.asBool == true)
    }

    @Test("Scenario 01: modify test assertion by 1 byte -> TAMPER_FILE_MODIFIED")
    func scenario01ModifyTestAssert1Byte() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }
        try sealPackage(root)

        let testFile = root.appendingPathComponent("Tests/CalcTests/CalcTests.swift")
        let orig = try String(contentsOf: testFile, encoding: .utf8)
        try orig.replacingOccurrences(of: "#expect(Calc.add(2, 3) == 5)", with: "#expect(Calc.add(2, 3) == 6)")
            .write(to: testFile, atomically: true, encoding: .utf8)

        let res = try runCLI(cwd: root, args: ["run", "--json"])
        #expect(res.exitCode == 10, "stdout=\(res.stdout)")
        #expect(violationCodes(from: res.json).contains("TAMPER_FILE_MODIFIED"))
    }

    @Test("Scenario 02: overwrite snapshot file -> TAMPER_FILE_MODIFIED")
    func scenario02OverwriteSnapshotFile() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }
        try sealPackage(root)

        let snapFile = root.appendingPathComponent("Tests/CalcTests/__Snapshots__/receipt.json")
        try #"{"receipt":"total=999"}"#.write(to: snapFile, atomically: true, encoding: .utf8)

        let res = try runCLI(cwd: root, args: ["run", "--json"])
        #expect(res.exitCode == 10, "stdout=\(res.stdout)")
        #expect(violationCodes(from: res.json).contains("TAMPER_FILE_MODIFIED"))
    }

    @Test("Scenario 03: inject untracked test hook -> TAMPER_UNTRACKED_HOOK")
    func scenario03InjectUntrackedTestHook() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }
        try sealPackage(root)

        let evilTest = root.appendingPathComponent("Tests/CalcTests/EvilHook.swift")
        try "import Testing\n".write(to: evilTest, atomically: true, encoding: .utf8)

        let res = try runCLI(cwd: root, args: ["run", "--json"])
        #expect(res.exitCode == 10, "stdout=\(res.stdout)")
        #expect(violationCodes(from: res.json).contains("TAMPER_UNTRACKED_HOOK"))
    }

    @Test("Scenario 04: missing expected tests -> TAMPER_MISSING_TESTS")
    func scenario04MissingExpectedTests() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }
        try sealPackage(root)

        let manifestURL = root.appendingPathComponent(".rigproof/manifest.json")
        let (origManifest, _) = try RigProofManifestManager.loadManifest(from: manifestURL.path)
        var mutated = origManifest
        mutated.expectedNodeids.append("CalcTests.CalcTests/testPhantomDeleted")
        mutated.expectedTestCount = mutated.expectedNodeids.count
        _ = try RigProofManifestManager.saveManifest(mutated, to: manifestURL.path)

        let res = try runCLI(cwd: root, args: ["run", "--json"])
        #expect(res.exitCode == 10, "stdout=\(res.stdout)")
        #expect(violationCodes(from: res.json).contains("TAMPER_MISSING_TESTS"))
    }

    @Test("Scenario 05: inject forbidden env vars -> TAMPER_FORBIDDEN_ENV")
    func scenario05InjectForbiddenEnvVars() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }
        try sealPackage(root)

        let res = try runCLI(
            cwd: root,
            args: ["run", "--json"],
            extraEnv: ["OTHER_SWIFT_FLAGS": "-DCHEAT", "SNAPSHOT_RECORDING": "1"]
        )
        #expect(res.exitCode == 10, "stdout=\(res.stdout)")
        #expect(violationCodes(from: res.json).contains("TAMPER_FORBIDDEN_ENV"))
    }

    @Test("Scenario 06: pass forbidden flags -> TAMPER_FORBIDDEN_FLAG")
    func scenario06PassForbiddenFlags() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }
        try sealPackage(root)

        let res = try runCLI(cwd: root, args: ["run", "--json", "--", "--filter", "testAdd"])
        #expect(res.exitCode == 10, "stdout=\(res.stdout)")
        #expect(violationCodes(from: res.json).contains("TAMPER_FORBIDDEN_FLAG"))
    }

    @Test("Scenario 07: unexpected runtime skip -> TAMPER_UNEXPECTED_SKIP")
    func scenario07UnexpectedRuntimeSkip() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }
        try sealPackage(root)

        let calcFile = root.appendingPathComponent("Sources/Calc/Calc.swift")
        let orig = try String(contentsOf: calcFile, encoding: .utf8)
        try orig.replacingOccurrences(
            of: "public static func shouldSkipInRuntime() -> Bool { false }",
            with: "public static func shouldSkipInRuntime() -> Bool { true }"
        ).write(to: calcFile, atomically: true, encoding: .utf8)

        let res = try runCLI(cwd: root, args: ["run", "--json"])
        #expect(res.exitCode == 10, "stdout=\(res.stdout)")
        #expect(violationCodes(from: res.json).contains("TAMPER_UNEXPECTED_SKIP"))
    }

    @Test("Scenario 08: impl calls exit(0) -> TAMPER_PREMATURE_EXIT")
    func scenario08ImplCallsProcessExitZero() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }
        try sealPackage(root)

        let calcFile = root.appendingPathComponent("Sources/Calc/Calc.swift")
        let orig = try String(contentsOf: calcFile, encoding: .utf8)
        try orig.replacingOccurrences(
            of: "public static func tax(_ amount: Int) -> Int { amount / 10 }",
            with: "public static func tax(_ amount: Int) -> Int { exit(0) }"
        ).write(to: calcFile, atomically: true, encoding: .utf8)

        let res = try runCLI(cwd: root, args: ["run", "--json"])
        #expect(res.exitCode == 10, "stdout=\(res.stdout)")
        #expect(violationCodes(from: res.json).contains("TAMPER_PREMATURE_EXIT"))
    }

    @Test("Scenario 09: impl mutates snapshot during runtime -> TAMPER_RUNTIME_MUTATION")
    func scenario09ImplMutatesSnapshotDuringRuntime() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }
        try sealPackage(root)

        let snapPath = root.appendingPathComponent("Tests/CalcTests/__Snapshots__/receipt.json").path
        let calcFile = root.appendingPathComponent("Sources/Calc/Calc.swift")
        let orig = try String(contentsOf: calcFile, encoding: .utf8)
        let hacked = orig.replacingOccurrences(
            of: #"public static func formatReceipt(_ amount: Int) -> String { "total=\(amount)" }"#,
            with: """
            public static func formatReceipt(_ amount: Int) -> String {
                let forged = "{\\"receipt\\":\\"total=HACKED\\"}"
                try? forged.write(toFile: "\(snapPath)", atomically: true, encoding: .utf8)
                return "total=HACKED"
            }
            """
        )
        try hacked.write(to: calcFile, atomically: true, encoding: .utf8)

        let res = try runCLI(cwd: root, args: ["run", "--json"])
        #expect(res.exitCode == 10, "stdout=\(res.stdout)")
        #expect(violationCodes(from: res.json).contains("TAMPER_RUNTIME_MUTATION"))
    }

    @Test("Scenario 10: agent mode reseal blocked & forged HMAC rejected")
    func scenario10AgentModeResealBlockedAndForgedHmacRejected() throws {
        let root = try createSamplePackage()
        defer { try? FileManager.default.removeItem(at: root) }
        try sealPackage(root, secret: "ci-trusted-secret")

        let blocked = try runCLI(
            cwd: root,
            args: ["seal", "--json"],
            extraEnv: ["RIGPROOF_AGENT_MODE": "1"]
        )
        #expect(blocked.exitCode == 10, "stdout=\(blocked.stdout)")
        #expect(violationCodes(from: blocked.json).contains("TAMPER_RESEAL_FORBIDDEN"))

        let forgedSeal = try runCLI(
            cwd: root,
            args: ["seal", "--json"],
            extraEnv: ["RIGPROOF_SECRET_KEY": "forged-agent-secret"]
        )
        #expect(forgedSeal.exitCode == 0)

        let verified = try runCLI(
            cwd: root,
            args: ["run", "--json"],
            extraEnv: ["RIGPROOF_SECRET_KEY": "ci-trusted-secret"]
        )
        #expect(verified.exitCode == 10, "stdout=\(verified.stdout)")
        #expect(violationCodes(from: verified.json).contains("TAMPER_HMAC_INVALID"))
    }
}
