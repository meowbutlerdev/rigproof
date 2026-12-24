import Foundation

public enum RigProofGlob {
    private static let prunedDirs: Set<String> = [
        ".git", ".build", ".swiftpm", ".rigproof", "DerivedData",
    ]

    public static func match(_ relPosix: String, pattern: String) -> Bool {
        var text = relPosix.replacingOccurrences(of: "\\", with: "/")
        if text.hasPrefix("./") { text = String(text.dropFirst(2)) }
        var pat = pattern.replacingOccurrences(of: "\\", with: "/")
        if pat.hasPrefix("./") { pat = String(pat.dropFirst(2)) }
        return matchBytes([UInt8](text.utf8), 0, [UInt8](pat.utf8), 0)
    }

    private static func matchBytes(_ text: [UInt8], _ ti: Int, _ pat: [UInt8], _ pi: Int) -> Bool {
        if pi == pat.count {
            return ti == text.count
        }
        // `**/` matches zero or more directories.
        if pi + 2 < pat.count && pat[pi] == 0x2a && pat[pi + 1] == 0x2a && pat[pi + 2] == 0x2f {
            if matchBytes(text, ti, pat, pi + 3) {
                return true
            }
            for i in ti..<text.count {
                if text[i] == 0x2f && matchBytes(text, i + 1, pat, pi + 3) {
                    return true
                }
            }
            return false
        }
        // `**` matches anything including `/`.
        if pi + 1 < pat.count && pat[pi] == 0x2a && pat[pi + 1] == 0x2a {
            for i in ti...text.count {
                if matchBytes(text, i, pat, pi + 2) {
                    return true
                }
            }
            return false
        }
        // `*` matches non-slash characters.
        if pat[pi] == 0x2a {
            for i in ti...text.count {
                if i > ti && text[i - 1] == 0x2f {
                    break
                }
                if matchBytes(text, i, pat, pi + 1) {
                    return true
                }
            }
            return false
        }
        // `?` matches a single non-slash character.
        if pat[pi] == 0x3f {
            if ti < text.count && text[ti] != 0x2f {
                return matchBytes(text, ti + 1, pat, pi + 1)
            }
            return false
        }
        if ti < text.count && text[ti] == pat[pi] {
            return matchBytes(text, ti + 1, pat, pi + 1)
        }
        return false
    }

    public static func walkWorkspaceFiles(
        projectRoot: String,
        excludePatterns: [String]
    ) -> [(rel: String, abs: String)] {
        let rootURL = URL(fileURLWithPath: projectRoot).resolvingSymlinksInPath()
        let rootPath = rootURL.path
        var results: [(rel: String, abs: String)] = []
        visit(rootPath: rootPath, dirPath: rootPath, excludePatterns: excludePatterns, out: &results)
        results.sort { $0.rel < $1.rel }
        return results
    }

    private static func visit(
        rootPath: String,
        dirPath: String,
        excludePatterns: [String],
        out: inout [(rel: String, abs: String)]
    ) {
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: dirPath) else { return }
        for name in names.sorted() {
            let full = (dirPath as NSString).appendingPathComponent(name)
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: full, isDirectory: &isDir) else { continue }

            let rel: String
            if full.hasPrefix(rootPath + "/") {
                rel = String(full.dropFirst(rootPath.count + 1))
            } else {
                rel = name
            }

            if isDir.boolValue {
                if prunedDirs.contains(name) { continue }
                if excludePatterns.contains(where: { match(rel, pattern: $0) || match("\(rel)/x", pattern: $0) }) {
                    continue
                }
                visit(rootPath: rootPath, dirPath: full, excludePatterns: excludePatterns, out: &out)
            } else {
                if excludePatterns.contains(where: { match(rel, pattern: $0) }) {
                    continue
                }
                out.append((rel: rel, abs: full))
            }
        }
    }
}
