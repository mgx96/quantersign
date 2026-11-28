// The phone's copy of Quantersign's canonical JSON rules (src/quantersign/canonical.py).
//
// The phone never signs bytes it cannot explain. It parses the intent bytes it
// receives, shows what it parsed, encodes that again with these rules, and
// signs only if the result is byte-for-byte what it received. So the screen
// and the signature can never disagree.

import Foundation

public enum JSONValue: Equatable, Sendable {
    case null
    case bool(Bool)
    case int(Int64)
    case string(String)
    case array([JSONValue])
    case object([Member])

    public struct Member: Equatable, Sendable {
        public let key: String
        public let value: JSONValue
    }

    public subscript(key: String) -> JSONValue? {
        guard case .object(let members) = self else { return nil }
        return members.first { $0.key == key }?.value
    }
}

public enum CanonicalJSONError: Error, Equatable, CustomStringConvertible {
    case invalid(String)
    public var description: String {
        switch self { case .invalid(let why): return why }
    }
}

// MARK: - Encoding (must match Python's json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False))

public func canonicalBytes(_ value: JSONValue) -> [UInt8] {
    var out: [UInt8] = []
    encode(value, into: &out)
    return out
}

private func encode(_ value: JSONValue, into out: inout [UInt8]) {
    switch value {
    case .null: out += Array("null".utf8)
    case .bool(let b): out += Array((b ? "true" : "false").utf8)
    case .int(let n): out += Array(String(n).utf8)
    case .string(let s): encodeString(s, into: &out)
    case .array(let items):
        out.append(UInt8(ascii: "["))
        for (i, item) in items.enumerated() {
            if i > 0 { out.append(UInt8(ascii: ",")) }
            encode(item, into: &out)
        }
        out.append(UInt8(ascii: "]"))
    case .object(let members):
        out.append(UInt8(ascii: "{"))
        for (i, member) in members.sorted(by: { codePointLess($0.key, $1.key) }).enumerated() {
            if i > 0 { out.append(UInt8(ascii: ",")) }
            encodeString(member.key, into: &out)
            out.append(UInt8(ascii: ":"))
            encode(member.value, into: &out)
        }
        out.append(UInt8(ascii: "}"))
    }
}

private func encodeString(_ s: String, into out: inout [UInt8]) {
    out.append(UInt8(ascii: "\""))
    for scalar in s.unicodeScalars {
        switch scalar.value {
        case 0x22: out += Array("\\\"".utf8)
        case 0x5C: out += Array("\\\\".utf8)
        case 0x0A: out += Array("\\n".utf8)
        case 0x0D: out += Array("\\r".utf8)
        case 0x09: out += Array("\\t".utf8)
        case 0x08: out += Array("\\b".utf8)
        case 0x0C: out += Array("\\f".utf8)
        case 0x00..<0x20: out += Array(String(format: "\\u%04x", scalar.value).utf8)
        default: out += Array(String(scalar).utf8)
        }
    }
    out.append(UInt8(ascii: "\""))
}

/// Python sorts dictionary keys by Unicode code point. Swift's normal string
/// comparison does something else, so compare code points directly.
func codePointLess(_ a: String, _ b: String) -> Bool {
    a.unicodeScalars.map(\.value).lexicographicallyPrecedes(b.unicodeScalars.map(\.value))
}

// MARK: - Parsing (strict: only what the canonical encoder could have written)

public func parseCanonical(_ bytes: [UInt8]) throws -> JSONValue {
    var parser = Parser(bytes: bytes)
    let value = try parser.value()
    guard parser.index == bytes.count else { throw CanonicalJSONError.invalid("extra bytes after JSON") }
    guard canonicalBytes(value) == bytes else {
        throw CanonicalJSONError.invalid("bytes are not in canonical form, refusing to sign them")
    }
    return value
}

private struct Parser {
    let bytes: [UInt8]
    var index = 0
    var depth = 0

    mutating func value() throws -> JSONValue {
        guard index < bytes.count else { throw CanonicalJSONError.invalid("unexpected end") }
        switch bytes[index] {
        case UInt8(ascii: "{"): return try object()
        case UInt8(ascii: "["): return try array()
        case UInt8(ascii: "\""): return .string(try string())
        case UInt8(ascii: "t"): try literal("true"); return .bool(true)
        case UInt8(ascii: "f"): try literal("false"); return .bool(false)
        case UInt8(ascii: "n"): try literal("null"); return .null
        case UInt8(ascii: "-"), UInt8(ascii: "0")...UInt8(ascii: "9"): return .int(try number())
        default: throw CanonicalJSONError.invalid("unexpected byte at \(index)")
        }
    }

    mutating func literal(_ word: String) throws {
        let w = Array(word.utf8)
        guard index + w.count <= bytes.count, Array(bytes[index..<index + w.count]) == w else {
            throw CanonicalJSONError.invalid("bad literal at \(index)")
        }
        index += w.count
    }

    mutating func number() throws -> Int64 {
        let start = index
        if bytes[index] == UInt8(ascii: "-") { index += 1 }
        while index < bytes.count, (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(bytes[index]) { index += 1 }
        if index < bytes.count, [UInt8(ascii: "."), UInt8(ascii: "e"), UInt8(ascii: "E")].contains(bytes[index]) {
            throw CanonicalJSONError.invalid("decimal numbers are not allowed")
        }
        guard let n = Int64(String(decoding: bytes[start..<index], as: UTF8.self)) else {
            throw CanonicalJSONError.invalid("bad or too large integer")
        }
        return n
    }

    mutating func string() throws -> String {
        index += 1  // opening quote
        var raw: [UInt8] = []
        while true {
            guard index < bytes.count else { throw CanonicalJSONError.invalid("unterminated string") }
            let byte = bytes[index]
            index += 1
            switch byte {
            case UInt8(ascii: "\""):
                guard let s = String(bytes: raw, encoding: .utf8) else {
                    throw CanonicalJSONError.invalid("string is not valid UTF-8")
                }
                return s
            case UInt8(ascii: "\\"):
                guard index < bytes.count else { throw CanonicalJSONError.invalid("bad escape") }
                let e = bytes[index]
                index += 1
                switch e {
                case UInt8(ascii: "\""): raw.append(0x22)
                case UInt8(ascii: "\\"): raw.append(0x5C)
                case UInt8(ascii: "/"): raw.append(0x2F)
                case UInt8(ascii: "n"): raw.append(0x0A)
                case UInt8(ascii: "r"): raw.append(0x0D)
                case UInt8(ascii: "t"): raw.append(0x09)
                case UInt8(ascii: "b"): raw.append(0x08)
                case UInt8(ascii: "f"): raw.append(0x0C)
                case UInt8(ascii: "u"):
                    let code = try hex4()
                    guard code < 0xD800 || code > 0xDFFF, let scalar = Unicode.Scalar(code) else {
                        throw CanonicalJSONError.invalid("escaped surrogates are not allowed")
                    }
                    raw += Array(String(scalar).utf8)
                default: throw CanonicalJSONError.invalid("bad escape")
                }
            case 0x00..<0x20:
                throw CanonicalJSONError.invalid("raw control character in string")
            default:
                raw.append(byte)
            }
        }
    }

    mutating func hex4() throws -> UInt32 {
        guard index + 4 <= bytes.count,
              let code = UInt32(String(decoding: bytes[index..<index + 4], as: UTF8.self), radix: 16)
        else { throw CanonicalJSONError.invalid("bad \\u escape") }
        index += 4
        return code
    }

    mutating func array() throws -> JSONValue {
        try enter()
        defer { depth -= 1 }
        index += 1
        var items: [JSONValue] = []
        if index < bytes.count, bytes[index] == UInt8(ascii: "]") { index += 1; return .array(items) }
        while true {
            items.append(try value())
            guard index < bytes.count else { throw CanonicalJSONError.invalid("unterminated array") }
            let c = bytes[index]
            index += 1
            if c == UInt8(ascii: "]") { return .array(items) }
            guard c == UInt8(ascii: ",") else { throw CanonicalJSONError.invalid("expected , or ]") }
        }
    }

    mutating func object() throws -> JSONValue {
        try enter()
        defer { depth -= 1 }
        index += 1
        var members: [JSONValue.Member] = []
        if index < bytes.count, bytes[index] == UInt8(ascii: "}") { index += 1; return .object(members) }
        while true {
            guard index < bytes.count, bytes[index] == UInt8(ascii: "\"") else {
                throw CanonicalJSONError.invalid("expected a key")
            }
            let key = try string()
            // Keys must be strictly increasing, which also rules out duplicate keys.
            if let last = members.last, !codePointLess(last.key, key) {
                throw CanonicalJSONError.invalid("keys out of order or repeated")
            }
            guard index < bytes.count, bytes[index] == UInt8(ascii: ":") else {
                throw CanonicalJSONError.invalid("expected :")
            }
            index += 1
            members.append(.init(key: key, value: try value()))
            guard index < bytes.count else { throw CanonicalJSONError.invalid("unterminated object") }
            let c = bytes[index]
            index += 1
            if c == UInt8(ascii: "}") { return .object(members) }
            guard c == UInt8(ascii: ",") else { throw CanonicalJSONError.invalid("expected , or }") }
        }
    }

    mutating func enter() throws {
        depth += 1
        if depth > 32 { throw CanonicalJSONError.invalid("nested too deeply") }
    }
}
