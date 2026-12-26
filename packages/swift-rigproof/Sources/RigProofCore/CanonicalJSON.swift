import Foundation

/// Deterministic JSON representation with canonical compact serialization
/// (sorted object keys, no whitespace, UTF-8) matching RigProof Spec v1.
public enum JSONValue: Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public var asString: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var asInt: Int? {
        if case .int(let n) = self { return Int(n) }
        if case .double(let d) = self { return Int(d) }
        return nil
    }

    public var asBool: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    public var asArray: [JSONValue]? {
        if case .array(let a) = self { return a }
        return nil
    }

    public var asObject: [String: JSONValue]? {
        if case .object(let o) = self { return o }
        return nil
    }

    public subscript(_ key: String) -> JSONValue? {
        if case .object(let o) = self { return o[key] }
        return nil
    }

    public func toCanonicalString() -> String {
        var out = ""
        writeCanonical(to: &out)
        return out
    }

    public func toCanonicalBytes() -> [UInt8] {
        [UInt8](toCanonicalString().utf8)
    }

    public func toPrettyString(indent: Int = 0) -> String {
        var out = ""
        writePretty(to: &out, indent: indent)
        return out
    }

    private func writeCanonical(to out: inout String) {
        switch self {
        case .null:
            out.append("null")
        case .bool(let b):
            out.append(b ? "true" : "false")
        case .int(let n):
            out.append(String(n))
        case .double(let d):
            if d.isFinite {
                if d.rounded() == d && abs(d) < 9e15 {
                    out.append(String(Int64(d)))
                } else {
                    out.append(String(d))
                }
            } else {
                out.append("null")
            }
        case .string(let s):
            Self.writeEscapedString(s, to: &out)
        case .array(let items):
            out.append("[")
            for (idx, item) in items.enumerated() {
                if idx > 0 { out.append(",") }
                item.writeCanonical(to: &out)
            }
            out.append("]")
        case .object(let dict):
            out.append("{")
            let keys = dict.keys.sorted()
            for (idx, key) in keys.enumerated() {
                if idx > 0 { out.append(",") }
                Self.writeEscapedString(key, to: &out)
                out.append(":")
                dict[key]!.writeCanonical(to: &out)
            }
            out.append("}")
        }
    }

    private func writePretty(to out: inout String, indent: Int) {
        switch self {
        case .null, .bool, .int, .double, .string:
            writeCanonical(to: &out)
        case .array(let items):
            if items.isEmpty {
                out.append("[]")
                return
            }
            out.append("[\n")
            let pad = String(repeating: " ", count: indent + 2)
            for (idx, item) in items.enumerated() {
                out.append(pad)
                item.writePretty(to: &out, indent: indent + 2)
                if idx + 1 < items.count { out.append(",") }
                out.append("\n")
            }
            out.append(String(repeating: " ", count: indent))
            out.append("]")
        case .object(let dict):
            if dict.isEmpty {
                out.append("{}")
                return
            }
            out.append("{\n")
            let pad = String(repeating: " ", count: indent + 2)
            let keys = dict.keys.sorted()
            for (idx, key) in keys.enumerated() {
                out.append(pad)
                Self.writeEscapedString(key, to: &out)
                out.append(": ")
                dict[key]!.writePretty(to: &out, indent: indent + 2)
                if idx + 1 < keys.count { out.append(",") }
                out.append("\n")
            }
            out.append(String(repeating: " ", count: indent))
            out.append("}")
        }
    }

    private static func writeEscapedString(_ s: String, to out: inout String) {
        out.append("\"")
        for scalar in s.unicodeScalars {
            switch scalar.value {
            case 0x22: out.append("\\\"")
            case 0x5c: out.append("\\\\")
            case 0x08: out.append("\\b")
            case 0x0c: out.append("\\f")
            case 0x0a: out.append("\\n")
            case 0x0d: out.append("\\r")
            case 0x09: out.append("\\t")
            case 0x00..<0x20:
                out.append(String(format: "\\u%04x", scalar.value))
            default:
                out.unicodeScalars.append(scalar)
            }
        }
        out.append("\"")
    }

    public static func parse(_ text: String) throws -> JSONValue {
        guard let data = text.data(using: .utf8) else {
            throw NSError(domain: "RigProofJSON", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid UTF-8"])
        }
        let raw = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
        return convert(raw)
    }

    private static func convert(_ raw: Any) -> JSONValue {
        if raw is NSNull {
            return .null
        }
        if let num = raw as? NSNumber {
            // Distinguish Bool from numeric NSNumber reliably across macOS and Linux.
            #if canImport(CoreFoundation) && canImport(ObjectiveC)
            if CFGetTypeID(num) == CFBooleanGetTypeID() {
                return .bool(num.boolValue)
            }
            #else
            if type(of: raw) == type(of: NSNumber(value: true)) {
                return .bool(num.boolValue)
            }
            #endif
            let objCType = String(cString: num.objCType)
            if objCType == "d" || objCType == "f" {
                let d = num.doubleValue
                if d.rounded() == d && abs(d) < 9e15 {
                    return .int(Int64(d))
                }
                return .double(d)
            }
            return .int(num.int64Value)
        }
        if let b = raw as? Bool {
            return .bool(b)
        }
        if let s = raw as? String {
            return .string(s)
        }
        if let arr = raw as? [Any] {
            return .array(arr.map { convert($0) })
        }
        if let dict = raw as? [String: Any] {
            var out: [String: JSONValue] = [:]
            for (k, v) in dict {
                out[k] = convert(v)
            }
            return .object(out)
        }
        return .null
    }
}
