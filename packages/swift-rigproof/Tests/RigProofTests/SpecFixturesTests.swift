import Foundation
import Testing
@testable import RigProofCore

@Suite("SpecFixturesTests")
struct SpecFixturesTests {
    private func fixturesDir() -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // RigProofTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // swift-rigproof
            .deletingLastPathComponent() // packages
            .deletingLastPathComponent() // repo root
            .appendingPathComponent("spec")
            .appendingPathComponent("fixtures")
    }

    @Test("Manifest HMAC and canonical JSON match spec/fixtures reference")
    func manifestHmacAndCanonicalJsonMatchReference() throws {
        let dir = fixturesDir()
        let samplePath = dir.appendingPathComponent("manifest.sample.json").path
        let expectedRaw = try String(contentsOf: dir.appendingPathComponent("manifest.expected.json"), encoding: .utf8)
        let expected = try JSONValue.parse(expectedRaw)

        let (manifest, manifestFileSha256) = try RigProofManifestManager.loadManifest(from: samplePath)
        let payload = RigProofManifestManager.canonicalManifestPayload(manifest)
        let payloadUtf8 = String(decoding: payload, as: UTF8.self)

        #expect(payloadUtf8 == expected["canonical_payload_utf8"]?.asString)
        #expect(manifestFileSha256 == expected["expected_manifest_file_sha256"]?.asString)

        let key = try #require(expected["secret_key_utf8"]?.asString)
        let computedHmac = RigProofManifestManager.computeManifestHmac(manifest, secretKey: [UInt8](key.utf8))
        #expect(computedHmac == expected["expected_hmac_sha256"]?.asString)
        #expect(RigProofManifestManager.verifyManifestHmac(manifest, secretKey: [UInt8](key.utf8)))
        #expect(!RigProofManifestManager.verifyManifestHmac(manifest, secretKey: [UInt8]("wrong-key".utf8)))
    }

    @Test("Audit event hash chain and summary match spec v1")
    func auditEventHashChainAndSummaryMatchSpecV1() throws {
        let eventsDir = fixturesDir().appendingPathComponent("events")
        let fm = FileManager.default
        let files = try fm.contentsOfDirectory(atPath: eventsDir.path)
            .filter { $0.hasSuffix(".jsonl") }
            .sorted()
            .map { eventsDir.appendingPathComponent($0) }
        #expect(files.count >= 2)

        let tmp = fm.temporaryDirectory.appendingPathComponent("rigproof_swift_spec_fixture_\(UUID().uuidString)")
        let targetEvents = tmp.appendingPathComponent(".rigproof/events")
        try fm.createDirectory(at: targetEvents, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }

        for f in files {
            let raw = try String(contentsOf: f, encoding: .utf8)
            for line in raw.components(separatedBy: "\n") where !line.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let parsed = try JSONValue.parse(line)
                let stored = try #require(parsed["record_sha256"]?.asString)
                let computed = RigProofTelemetry.computeRecordHashJSON(parsed)
                #expect(RigProofCrypto.timingSafeEqualHex(stored, computed), "Hash mismatch in \(f.lastPathComponent)")
            }
            try fm.copyItem(at: f, to: targetEvents.appendingPathComponent(f.lastPathComponent))
        }

        let summary = RigProofTelemetry.summarizeAudit(projectRoot: tmp.path, last: 20)
        #expect(summary.integrityOk)
        #expect(summary.corruptedFiles.isEmpty)
        #expect(summary.totalEvents == files.count)
        #expect(summary.lastRunCertifiedPass)
    }
}
