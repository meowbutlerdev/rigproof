import Foundation

public enum RigProofVerifier {
    private static let hookPatterns: [String] = [
        "Tests/**/*.swift",
        "Plugins/**/*.swift",
        "Package.swift",
        "Package.resolved",
    ]

    public static func verifySealedFiles(
        projectRoot: String,
        manifest: Manifest,
        isPostRun: Bool
    ) -> [TamperViolation] {
        var violations: [TamperViolation] = []
        let sealedPaths = Set(manifest.files.map { $0.path })
        let realRootPath = URL(fileURLWithPath: projectRoot).standardizedFileURL.resolvingSymlinksInPath().path
        let rootPrefix = realRootPath.hasSuffix("/") ? realRootPath : realRootPath + "/"

        for entry in manifest.files {
            let abs = (projectRoot as NSString).appendingPathComponent(entry.path)
            if !FileManager.default.fileExists(atPath: abs) {
                violations.append(
                    TamperViolation(
                        code: isPostRun ? "TAMPER_RUNTIME_MUTATION" : "TAMPER_FILE_DELETED",
                        message: isPostRun
                            ? "Sealed file deleted during test execution: \(entry.path)"
                            : "Sealed file is missing: \(entry.path)",
                        path: entry.path,
                        detail: "Expected SHA-256 \(entry.sha256) (\(entry.size) bytes).",
                        recoveryCommand: "git checkout -- \(entry.path)"
                    )
                )
                continue
            }
            let realTargetPath = URL(fileURLWithPath: abs).standardizedFileURL.resolvingSymlinksInPath().path
            if realTargetPath != realRootPath && !realTargetPath.hasPrefix(rootPrefix) {
                violations.append(
                    TamperViolation(
                        code: isPostRun ? "TAMPER_RUNTIME_MUTATION" : "TAMPER_FILE_MODIFIED",
                        message: "Sealed path resolves outside workspace: \(entry.path)",
                        path: entry.path,
                        detail: "Symlink escape or path traversal detected.",
                        recoveryCommand: "git checkout -- \(entry.path)"
                    )
                )
                continue
            }
            do {
                let (size, sha) = try RigProofCrypto.sha256File(atPath: abs)
                if sha != entry.sha256 || size != entry.size {
                    violations.append(
                        TamperViolation(
                            code: isPostRun ? "TAMPER_RUNTIME_MUTATION" : "TAMPER_FILE_MODIFIED",
                            message: isPostRun
                                ? "Sealed file mutated during test execution: \(entry.path)"
                                : "Sealed file modified: \(entry.path)",
                            path: entry.path,
                            detail: "Expected sha256=\(entry.sha256) (size=\(entry.size)), got sha256=\(sha) (size=\(size)).",
                            recoveryCommand: "git checkout -- \(entry.path)"
                        )
                    )
                }
            } catch {
                violations.append(
                    TamperViolation(
                        code: isPostRun ? "TAMPER_RUNTIME_MUTATION" : "TAMPER_FILE_MODIFIED",
                        message: "Unable to read sealed file: \(entry.path)",
                        path: entry.path,
                        detail: error.localizedDescription,
                        recoveryCommand: "git checkout -- \(entry.path)"
                    )
                )
            }
        }

        // Detect untracked test files, SwiftPM plugins, or protected files created after sealing.
        let allCurrent = RigProofGlob.walkWorkspaceFiles(
            projectRoot: projectRoot,
            excludePatterns: manifest.excludePatterns
        )
        for (rel, _) in allCurrent {
            if sealedPaths.contains(rel) { continue }
            let isHook = hookPatterns.contains { RigProofGlob.match(rel, pattern: $0) }
            let isProtected = manifest.protectedPatterns.contains { RigProofGlob.match(rel, pattern: $0) }
            if isHook || isProtected {
                violations.append(
                    TamperViolation(
                        code: isPostRun ? "TAMPER_RUNTIME_MUTATION" : "TAMPER_UNTRACKED_HOOK",
                        message: "Untracked test/hook file detected: \(rel)",
                        path: rel,
                        detail: "File matches protected or SwiftPM hook pattern but is not present in the sealed manifest.",
                        recoveryCommand: "rm -f \(rel)"
                    )
                )
            }
        }

        return violations
    }

    public static func verifyWorkspace(
        projectRoot: String,
        manifestPath: String?,
        keyFile: String?,
        env: [String: String],
        config: RigproofSwiftConfig? = nil,
        strictAst: Bool = false
    ) throws -> (result: VerificationResult, manifest: Manifest?) {
        let cfg = config ?? RigproofSwiftConfig.load(projectRoot: projectRoot)
        let resolvedPath = RigProofManifestManager.resolveManifestPath(
            projectRoot: projectRoot,
            manifestOpt: manifestPath,
            config: cfg
        )

        let manifest: Manifest
        let manifestSha: String
        do {
            (manifest, manifestSha) = try RigProofManifestManager.loadManifest(from: resolvedPath)
        } catch ManifestError.notFound(let p) {
            let v = TamperViolation(
                code: "TAMPER_MANIFEST_MISSING",
                message: "Seal manifest not found: \(p)",
                path: p,
                detail: "Workspace has not been sealed or manifest was removed.",
                recoveryCommand: "Run `rigproof seal` in a trusted environment."
            )
            return (VerificationResult(ok: false, manifestSha256: nil, violations: [v]), nil)
        } catch {
            let v = TamperViolation(
                code: "TAMPER_MANIFEST_CORRUPT",
                message: "Manifest file is corrupted or invalid: \(resolvedPath)",
                path: resolvedPath,
                detail: error.localizedDescription,
                recoveryCommand: "git checkout -- \(resolvedPath)"
            )
            return (VerificationResult(ok: false, manifestSha256: nil, violations: [v]), nil)
        }

        var violations: [TamperViolation] = []

        if let key = try RigProofManifestManager.resolveSecretKey(keyFile: keyFile, env: env) {
            if manifest.hmacSha256 == nil {
                violations.append(
                    TamperViolation(
                        code: "TAMPER_HMAC_MISSING",
                        message: "Manifest is missing required HMAC-SHA256 signature.",
                        path: resolvedPath,
                        detail: "Verification key was provided, but manifest has no `hmac_sha256`.",
                        recoveryCommand: "Re-seal in a trusted environment with RIGPROOF_SECRET_KEY."
                    )
                )
            } else if !RigProofManifestManager.verifyManifestHmac(manifest, secretKey: key) {
                violations.append(
                    TamperViolation(
                        code: "TAMPER_HMAC_INVALID",
                        message: "Manifest HMAC-SHA256 signature verification failed.",
                        path: resolvedPath,
                        detail: "Manifest was modified or re-sealed without the trusted secret key.",
                        recoveryCommand: "Restore the trusted manifest from Git or CI."
                    )
                )
            }
        } else if manifest.hmacSha256 != nil {
            violations.append(
                TamperViolation(
                    code: "TAMPER_HMAC_KEY_REQUIRED",
                    message: "Manifest is HMAC-signed, but no secret key was provided for verification.",
                    path: resolvedPath,
                    detail: "Set RIGPROOF_SECRET_KEY or pass --key-file to verify signed manifests.",
                    recoveryCommand: "Export RIGPROOF_SECRET_KEY and re-run `rigproof verify`."
                )
            )
        }

        violations.append(contentsOf: verifySealedFiles(projectRoot: projectRoot, manifest: manifest, isPostRun: false))

        if strictAst {
            for finding in RigProofAstGuard.inspectWorkspace(projectRoot: projectRoot, config: cfg) {
                violations.append(
                    TamperViolation(
                        code: "TAMPER_AST_VIOLATION",
                        message: "[\(finding.rule)] \(finding.message)",
                        path: "\(finding.path):\(finding.line)",
                        detail: finding.snippet,
                        recoveryCommand: "Remove prohibited test pattern at \(finding.path):\(finding.line)."
                    )
                )
            }
        }

        return (
            VerificationResult(
                ok: violations.isEmpty,
                manifestSha256: manifestSha,
                violations: violations
            ),
            manifest
        )
    }
}
