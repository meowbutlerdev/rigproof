import Foundation

public struct RigproofSwiftConfig: Equatable {
    public var manifestPath: String
    public var protectedPatterns: [String]
    public var extraProtectedPatterns: [String]
    public var excludePatterns: [String]
    public var maxChars: Int

    public static let defaultProtectedPatterns: [String] = [
        "Tests/**/*.swift",
        "**/__Snapshots__/**",
        "**/__snapshots__/**",
        "**/Fixtures/**",
        "**/fixtures/**",
        "Package.swift",
        "Package.resolved",
    ]

    public static let defaultExcludePatterns: [String] = [
        ".git/**",
        ".build/**",
        ".swiftpm/**",
        ".rigproof/**",
        "DerivedData/**",
    ]

    public init(
        manifestPath: String = ".rigproof/manifest.json",
        protectedPatterns: [String] = defaultProtectedPatterns,
        extraProtectedPatterns: [String] = [],
        excludePatterns: [String] = defaultExcludePatterns,
        maxChars: Int = 4000
    ) {
        self.manifestPath = manifestPath
        self.protectedPatterns = protectedPatterns
        self.extraProtectedPatterns = extraProtectedPatterns
        self.excludePatterns = excludePatterns
        self.maxChars = maxChars
    }

    public var allProtectedPatterns: [String] {
        var seen = Set<String>()
        var out: [String] = []
        for p in protectedPatterns + extraProtectedPatterns {
            if seen.insert(p).inserted {
                out.append(p)
            }
        }
        return out
    }

    public static func load(projectRoot: String) -> RigproofSwiftConfig {
        let cfgPath = (projectRoot as NSString).appendingPathComponent(".rigproof/config.json")
        guard
            FileManager.default.fileExists(atPath: cfgPath),
            let raw = try? String(contentsOfFile: cfgPath, encoding: .utf8),
            let parsed = try? JSONValue.parse(raw)
        else {
            return RigproofSwiftConfig()
        }

        var cfg = RigproofSwiftConfig()
        if let mp = parsed["manifest_path"]?.asString, !mp.isEmpty {
            cfg.manifestPath = mp
        }
        if let pp = parsed["protected_patterns"]?.asArray {
            let list = pp.compactMap { $0.asString }
            if !list.isEmpty { cfg.protectedPatterns = list }
        }
        if let ep = parsed["extra_protected_patterns"]?.asArray {
            cfg.extraProtectedPatterns = ep.compactMap { $0.asString }
        }
        if let ex = parsed["exclude_patterns"]?.asArray {
            let list = ex.compactMap { $0.asString }
            if !list.isEmpty { cfg.excludePatterns = list }
        }
        if let mc = parsed["max_chars"]?.asInt, mc > 0 {
            cfg.maxChars = mc
        }
        return cfg
    }
}
