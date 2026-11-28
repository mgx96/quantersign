// A standing permission, shown in plain words. Must match src/quantersign/mandate.py.

import CryptoKit
import Foundation

public let mandateDomain: [UInt8] = Array("quantersign/1 mandate".utf8) + [0]

public struct PendingMandate: Sendable {
    public let id: String
    public let audience: String
    public let delegateFingerprint: String?
    public let issuedAt: Int64
    public let expiresAt: Int64
    public let rules: [JSONValue.Member]
    public let messageToSign: Data

    public init(canonical bytes: [UInt8], claimedID: String) throws {
        let value = try parseCanonical(bytes)
        guard case .object(let fields) = value else { throw CanonicalJSONError.invalid("mandate must be an object") }
        let expected = ["actions", "audience", "delegate", "expires_at", "issued_at", "kind", "nonce", "version"]
        guard fields.map(\.key) == expected else { throw CanonicalJSONError.invalid("mandate has unexpected fields") }
        guard case .string(intentVersion) = value["version"], case .string("mandate") = value["kind"],
              case .string(let audience) = value["audience"], !audience.isEmpty,
              case .string(let nonce) = value["nonce"], !nonce.isEmpty,
              case .int(let issued) = value["issued_at"], case .int(let expires) = value["expires_at"],
              expires > issued,
              case .object(let rules) = value["actions"], !rules.isEmpty
        else { throw CanonicalJSONError.invalid("mandate fields have the wrong types") }

        switch value["delegate"] {
        case .null?:
            delegateFingerprint = nil
        case .object? where value["delegate"]?["algorithm"] != nil:
            guard case .string(let algorithm)? = value["delegate"]?["algorithm"],
                  case .string(let b64)? = value["delegate"]?["public_key"],
                  let publicKey = Data(base64Encoded: b64)
            else { throw CanonicalJSONError.invalid("bad delegate") }
            delegateFingerprint = fingerprint(computeKeyID(algorithm: algorithm, publicKey: publicKey))
        default:
            throw CanonicalJSONError.invalid("bad delegate")
        }
        for rule in rules {
            guard case .object = rule.value, case .object? = rule.value["params"] else {
                throw CanonicalJSONError.invalid("each rule needs params")
            }
        }

        let message = Data(mandateDomain + bytes)
        let id = String(SHA256.hash(data: message).hexString.prefix(16))
        guard id == claimedID else { throw CanonicalJSONError.invalid("request id does not match its contents") }

        self.id = id
        self.audience = audience
        self.issuedAt = issued
        self.expiresAt = expires
        self.rules = rules
        self.messageToSign = message
    }

    public var days: Int64 { (expiresAt - issuedAt) / 86400 }
}

extension PendingMandate: Approvable {
    public var title: String { "Standing permission" }
    public var subtitle: String { rules.map(\.key).joined(separator: ", ") + " for \(days) days" }
    public var isStanding: Bool { true }
    public func decisionSecondsLeft(now: Date) -> Int64? { nil }

    public var signingReason: String {
        "Allow agents to " + rules.map(\.key).joined(separator: ", ") + " for \(days) days"
    }

    public var displayRows: [(label: String, value: String)] {
        var rows: [(String, String)] = [
            ("For", audience),
            ("Who", delegateFingerprint.map { "Only the agent with key \($0)" } ?? "Any agent connected to it"),
        ]
        for rule in rules {
            rows.append(("May", rule.key))
            guard case .object(let params)? = rule.value["params"] else { continue }
            let money = rule.value["params"]?["currency"] == .object([.init(key: "equals", value: .string("USD"))])
            for param in params {
                rows.append(("  " + param.key.capitalizedFirst, constraintText(param.key, param.value, money: money)))
            }
            if case .int(let limit)? = rule.value["daily_budget"]?["max"],
               case .string(let counted)? = rule.value["daily_budget"]?["param"] {
                let text = money && counted == "amount" ? formatUSD(cents: limit) : String(limit)
                rows.append(("  Per day", "at most \(text) in total"))
            }
        }
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        rows.append(("Until", formatter.string(from: Date(timeIntervalSince1970: TimeInterval(expiresAt))) + " (\(days) days)"))
        return rows
    }

    public var warnings: [String] {
        var found = ["Agents may act without asking you again, within these limits, until it expires or you revoke it."]
        if days > 31 { found.append("This lasts more than a month.") }
        for rule in rules {
            if case .object(let params)? = rule.value["params"] {
                for param in params where param.value == .object([.init(key: "any", value: .bool(true))]) {
                    found.append("\(rule.key): \(param.key) may be anything.")
                }
                if rule.value["daily_budget"] == nil, params.contains(where: { $0.key == "amount" }) {
                    found.append("\(rule.key) has no daily budget.")
                }
            }
        }
        return found
    }
}

private func constraintText(_ name: String, _ constraint: JSONValue, money: Bool) -> String {
    func show(_ value: JSONValue) -> String {
        if money, name == "amount", case .int(let cents) = value { return formatUSD(cents: cents) }
        if case .string(let s) = value { return s }
        return String(decoding: canonicalBytes(value), as: UTF8.self)
    }
    if constraint["any"] == .bool(true) { return "anything" }
    var parts: [String] = []
    if let v = constraint["equals"] { parts.append("exactly \(show(v))") }
    if case .array(let options)? = constraint["one_of"] { parts.append("one of " + options.map(show).joined(separator: ", ")) }
    if let v = constraint["min"] { parts.append("at least \(show(v))") }
    if let v = constraint["max"] { parts.append("at most \(show(v))" + (money && name == "amount" ? " each" : "")) }
    return parts.joined(separator: ", ")
}
