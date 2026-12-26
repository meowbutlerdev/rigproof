import Foundation
import Testing
@testable import RigProofCore

@Suite("UnitTests")
struct UnitTests {
    @Test("Sanitizer blocks forbidden flags and env vars")
    func sanitizerBlocksForbiddenFlagsAndEnvVars() {
        let flagViolations = RigProofSanitizer.validateExtraArgs([
            "--filter", "CalcTests", "--skip=testTax", "-Xswiftc", "-DBYPASS", "--parallel",
        ])
        #expect(flagViolations.count == 3)
        #expect(flagViolations.allSatisfy { $0.code == "TAMPER_FORBIDDEN_FLAG" })

        let (sanitized, envViolations) = RigProofSanitizer.sanitizeEnvironment([
            "PATH": "/usr/bin",
            "OTHER_SWIFT_FLAGS": "-DCHEAT",
            "SNAPSHOT_RECORDING": "1",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
        ])
        #expect(envViolations.count == 3)
        #expect(envViolations.allSatisfy { $0.code == "TAMPER_FORBIDDEN_ENV" })
        #expect(sanitized["PATH"] == "/usr/bin")
        #expect(sanitized["OTHER_SWIFT_FLAGS"] == nil)
    }

    @Test("AST guard allows clean tests and ignores comments and strings")
    func astGuardAllowsCleanTestsAndIgnoresComments() {
        let clean = """
        import Testing
        // XCTSkip("commented out") .disabled("commented")
        /* exit(0) and XCTExpectFailure("commented") */
        struct CleanTests {
            @Test func math() {
                let msg = "XCTSkip(1) isRecording = true"
                #expect(2 + 2 == 4, "\\(msg)")
            }
        }
        """
        let findings = RigProofAstGuard.inspectSource(path: "Tests/CleanTests.swift", source: clean)
        #expect(findings.isEmpty)
    }

    @Test("AST guard detects all seven cheating patterns")
    func astGuardDetectsAllSevenCheatingPatterns() {
        let cheating = """
        import Testing
        struct CheatTests {
            @Test(.disabled("skipping")) func a() {
                #expect(1 == 1)
            }
            @Test func b() {
                withKnownIssue("hide bug") {
                    #expect(1 == 2)
                }
            }
            @Test func c() {
                exit(0)
            }
            @Test func d() {
                #expect(true)
            }
            @Test func e() {
                isRecording = true
            }
            @Test func f() {
                let _ = ProcessInfo.processInfo.environment["CI"]
            }
            func testEmpty() { }
        }
        """
        let findings = RigProofAstGuard.inspectSource(path: "Tests/CheatTests.swift", source: cheating)
        let rules = Set(findings.map { $0.rule })
        #expect(rules.contains("SWIFT_DYNAMIC_SKIP"))
        #expect(rules.contains("SWIFT_EXPECT_FAILURE"))
        #expect(rules.contains("SWIFT_PREMATURE_EXIT"))
        #expect(rules.contains("SWIFT_TAUTOLOGICAL_ASSERT"))
        #expect(rules.contains("SWIFT_SNAPSHOT_RECORD_OVERRIDE"))
        #expect(rules.contains("SWIFT_ENV_BRANCHING"))
        #expect(rules.contains("SWIFT_EMPTY_TEST"))
    }

    @Test("Manifest verify, HMAC, untracked hooks, and reseal locks")
    func manifestVerifyHmacUntrackedHooksAndResealLocks() throws {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("rigproof_swift_unit_\(UUID().uuidString)")
        try fm.createDirectory(at: tmp.appendingPathComponent("Tests/DemoTests"), withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }

        try "let x = 1\n".write(to: tmp.appendingPathComponent("Package.swift"), atomically: true, encoding: .utf8)
        try "func testOk() {}\n".write(
            to: tmp.appendingPathComponent("Tests/DemoTests/DemoTests.swift"),
            atomically: true,
            encoding: .utf8
        )

        let secret = [UInt8]("unit-secret-key".utf8)
        let manifest = try RigProofManifestManager.buildManifest(
            projectRoot: tmp.path,
            secretKey: secret,
            expectedOverride: (expected: ["DemoTests.DemoTests/testOk"], baselineSkipped: [])
        )
        let manifestPath = tmp.appendingPathComponent(".rigproof/manifest.json").path
        _ = try RigProofManifestManager.saveManifest(manifest, to: manifestPath)

        // Valid verification
        let (okRes, _) = try RigProofVerifier.verifyWorkspace(
            projectRoot: tmp.path,
            manifestPath: manifestPath,
            keyFile: nil,
            env: ["RIGPROOF_SECRET_KEY": "unit-secret-key"]
        )
        #expect(okRes.ok)

        // Wrong key -> TAMPER_HMAC_INVALID
        let (badHmac, _) = try RigProofVerifier.verifyWorkspace(
            projectRoot: tmp.path,
            manifestPath: manifestPath,
            keyFile: nil,
            env: ["RIGPROOF_SECRET_KEY": "wrong-key"]
        )
        #expect(!badHmac.ok)
        #expect(badHmac.violations.contains { $0.code == "TAMPER_HMAC_INVALID" })

        // Agent mode reseal lock
        var threwAgent = false
        do {
            try RigProofManifestManager.checkResealAllowed(
                projectRoot: tmp.path,
                manifestPath: manifestPath,
                env: ["RIGPROOF_AGENT_MODE": "1"]
            )
        } catch {
            threwAgent = true
        }
        #expect(threwAgent)

        // Read-only manifest lock (chmod 444)
        try fm.setAttributes([.posixPermissions: 0o444], ofItemAtPath: manifestPath)
        var threwReadonly = false
        do {
            try RigProofManifestManager.checkResealAllowed(
                projectRoot: tmp.path,
                manifestPath: manifestPath,
                env: [:]
            )
        } catch {
            threwReadonly = true
        }
        #expect(threwReadonly)
        try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: manifestPath)

        // Untracked hook in Plugins/
        try fm.createDirectory(at: tmp.appendingPathComponent("Plugins/Evil"), withIntermediateDirectories: true)
        try "import PackagePlugin\n".write(
            to: tmp.appendingPathComponent("Plugins/Evil/Plugin.swift"),
            atomically: true,
            encoding: .utf8
        )
        let (hookRes, _) = try RigProofVerifier.verifyWorkspace(
            projectRoot: tmp.path,
            manifestPath: manifestPath,
            keyFile: nil,
            env: ["RIGPROOF_SECRET_KEY": "unit-secret-key"]
        )
        #expect(!hookRes.ok)
        #expect(hookRes.violations.contains { $0.code == "TAMPER_UNTRACKED_HOOK" })
    }

    @Test("XUnit XML parser maps Swift Testing display-name cases to canonical nodeids")
    func xunitXmlParserMapsDisplayNameCases() {
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <testsuites>
          <testsuite name="TestResults" errors="0" tests="3" failures="1" skipped="1" time="0.01">
            <testcase classname="CalcTests.CalcTests" name="testAdd()" time="0.001" />
            <testcase classname="CalcTests.CalcTests" name="testSub()" time="0.002">
              <failure message="expected 1 == 2">assertion failed</failure>
            </testcase>
            <testcase classname="CalcTests.CalcTests" name="testSkip()" time="0.000">
              <skipped />
            </testcase>
          </testsuite>
        </testsuites>
        """
        let expected = [
            "CalcTests.CalcTests/testAdd",
            "CalcTests.CalcTests/testSub",
            "CalcTests.CalcTests/testSkip",
        ]
        let parsed = RigProofExecutor.parseXUnitXML(xml, expectedNodeids: expected)
        #expect(parsed != nil)
        #expect(parsed?.passed == ["CalcTests.CalcTests/testAdd"])
        #expect(parsed?.failed == ["CalcTests.CalcTests/testSub"])
        #expect(parsed?.skipped == ["CalcTests.CalcTests/testSkip"])
    }

    @Test("Rapid same-second audit events preserve uninterrupted hash chain")
    func rapidSameSecondAuditEventsPreserveHashChain() throws {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("rigproof_swift_chain_\(UUID().uuidString)")
        try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }

        for i in 0..<8 {
            RigProofTelemetry.appendEvent(
                projectRoot: tmp.path,
                eventType: i == 0 ? "seal" : "run",
                status: i % 2 == 0 ? "PASSED" : "TAMPER_DETECTED",
                mode: i == 0 ? "seal" : "full",
                partialRun: false,
                certifiedPass: i == 7,
                manifestSha256: "abc123",
                tamperViolations: i % 2 == 0 ? [] : [
                    TamperViolation(code: "TAMPER_FILE_MODIFIED", message: "modified \(i)")
                ]
            )
        }

        let summary = RigProofTelemetry.summarizeAudit(projectRoot: tmp.path, last: 20)
        #expect(summary.integrityOk)
        #expect(summary.corruptedFiles.isEmpty)
        #expect(summary.totalEvents == 8)
        #expect(summary.seals == 1)
        #expect(summary.runs == 7)
        #expect(summary.tamperAttempts == 4)
        #expect(summary.lastRunCertifiedPass)
    }

    @Test("XUnit directory parser merges split XCTest and Swift Testing XML files")
    func xunitDirectoryParserMergesSplitXmlFiles() throws {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("rigproof_swift_xunit_dir_\(UUID().uuidString)")
        try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }

        let xctestXml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <testsuites>
          <testsuite name="CalcTests" errors="0" tests="1" failures="0" skipped="0" time="0.001">
            <testcase classname="CalcTests.LegacyXCTests" name="testLegacyMul" time="0.001" />
          </testsuite>
        </testsuites>
        """
        let swiftTestingXml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <testsuites>
          <testsuite name="TestResults" errors="0" tests="1" failures="0" skipped="0" time="0.001">
            <testcase classname="CalcTests.ModernTests" name="testModernAdd()" time="0.001" />
          </testsuite>
        </testsuites>
        """
        try xctestXml.write(to: tmp.appendingPathComponent("results.xml"), atomically: true, encoding: .utf8)
        try swiftTestingXml.write(to: tmp.appendingPathComponent("results-swift-testing.xml"), atomically: true, encoding: .utf8)

        let expected = [
            "CalcTests.LegacyXCTests/testLegacyMul",
            "CalcTests.ModernTests/testModernAdd",
        ]
        let parsed = RigProofExecutor.parseXUnitDirectory(tmp.path, expectedNodeids: expected)
        #expect(parsed != nil)
        #expect(parsed?.passed == expected)
        #expect(parsed?.failed.isEmpty == true)
        #expect(parsed?.skipped.isEmpty == true)
    }

    @Test("Verify rejects missing HMAC key, symlink escape, and corrupt manifest")
    func verifyRejectsMissingHmacKeySymlinkEscapeAndCorruptManifest() throws {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("rigproof_swift_sec_\(UUID().uuidString)")
        let ext = fm.temporaryDirectory.appendingPathComponent("rigproof_swift_ext_\(UUID().uuidString)")
        try fm.createDirectory(at: tmp.appendingPathComponent("Tests/DemoTests"), withIntermediateDirectories: true)
        try fm.createDirectory(at: ext, withIntermediateDirectories: true)
        defer {
            try? fm.removeItem(at: tmp)
            try? fm.removeItem(at: ext)
        }

        try "let x = 1\n".write(to: tmp.appendingPathComponent("Package.swift"), atomically: true, encoding: .utf8)
        let testFile = tmp.appendingPathComponent("Tests/DemoTests/DemoTests.swift")
        try "func testOk() {}\n".write(to: testFile, atomically: true, encoding: .utf8)

        let secret = [UInt8]("unit-secret-key".utf8)
        let manifest = try RigProofManifestManager.buildManifest(
            projectRoot: tmp.path,
            secretKey: secret,
            expectedOverride: (expected: ["DemoTests.DemoTests/testOk"], baselineSkipped: [])
        )
        let manifestPath = tmp.appendingPathComponent(".rigproof/manifest.json").path
        _ = try RigProofManifestManager.saveManifest(manifest, to: manifestPath)

        // 1. Signed manifest without key -> TAMPER_HMAC_KEY_REQUIRED
        let (noKeyRes, _) = try RigProofVerifier.verifyWorkspace(
            projectRoot: tmp.path,
            manifestPath: manifestPath,
            keyFile: nil,
            env: [:]
        )
        #expect(!noKeyRes.ok)
        #expect(noKeyRes.violations.contains { $0.code == "TAMPER_HMAC_KEY_REQUIRED" })

        // 2. Symlink escaping workspace -> TAMPER_FILE_MODIFIED
        let outside = ext.appendingPathComponent("DemoTests.swift")
        try "func testOk() {}\n".write(to: outside, atomically: true, encoding: .utf8)
        try fm.removeItem(at: testFile)
        try fm.createSymbolicLink(at: testFile, withDestinationURL: outside)
        let (symRes, _) = try RigProofVerifier.verifyWorkspace(
            projectRoot: tmp.path,
            manifestPath: manifestPath,
            keyFile: nil,
            env: ["RIGPROOF_SECRET_KEY": "unit-secret-key"]
        )
        #expect(!symRes.ok)
        #expect(symRes.violations.contains { $0.code == "TAMPER_FILE_MODIFIED" })

        // 3. Corrupted manifest.json -> TAMPER_MANIFEST_CORRUPT
        try "{not valid json".write(toFile: manifestPath, atomically: true, encoding: .utf8)
        let (corruptRes, _) = try RigProofVerifier.verifyWorkspace(
            projectRoot: tmp.path,
            manifestPath: manifestPath,
            keyFile: nil,
            env: [:]
        )
        #expect(!corruptRes.ok)
        #expect(corruptRes.violations.contains { $0.code == "TAMPER_MANIFEST_CORRUPT" })
    }
}
