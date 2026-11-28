// What the phone shows you, built only from the bytes it will sign.

import CryptoKit
import Foundation

/// Must match DOMAIN in src/quantersign/intent.py.
public let intentDomain: [UInt8] = Array("quantersign/1 intent".utf8) + [0]
public let intentVersion = "quantersign/1"

public struct PendingIntent: Identifiable, Sendable, Equatable {
    public let id: String
    public let action: String
    public let audience: String
    public let issuedAt: Int64
    public let expiresAt: Int64
    public let params: [JSONValue.Member]
    /// Exactly what the Secure Enclave will sign: the domain label plus the intent bytes.
    public let messageToSign: Data

    /// Parses intent bytes from the relay. Throws rather than show anything it
    /// is not sure about.
    public init(canonical bytes: [UInt8], claimedID: String) throws {
        let value = try parseCanonical(bytes)
        guard case .object(let fields) = value else { throw CanonicalJSONError.invalid("intent must be an object") }
        let expected = ["action", "audience", "expires_at", "issued_at", "nonce", "params", "version"]
        guard fields.map(\.key) == expected else { throw CanonicalJSONError.invalid("intent has unexpected fields") }
        guard case .string(let version) = value["version"], version == intentVersion else {
            throw CanonicalJSONError.invalid("unsupported intent version")
        }
        guard case .string(let action) = value["action"], !action.isEmpty,
              case .string(let audience) = value["audience"], !audience.isEmpty,
              case .string(let nonce) = value["nonce"], !nonce.isEmpty,
              case .int(let issued) = value["issued_at"],
              case .int(let expires) = value["expires_at"],
              case .object(let params) = value["params"]
        else { throw CanonicalJSONError.invalid("intent fields have the wrong types") }

        let message = Data(intentDomain + bytes)
        let digest = SHA256.hash(data: message).hexString
        let id = String(digest.prefix(16))
        // The relay says which request this is. If its label does not match
        // the bytes, something is wrong with the relay: show nothing.
        guard id == claimedID else { throw CanonicalJSONError.invalid("request id does not match its contents") }

        self.id = id
        self.action = action
        self.audience = audience
        self.issuedAt = issued
        self.expiresAt = expires
        self.params = params
        self.messageToSign = message
    }

    /// Rows to show, in plain words. Money is USD cents in Quantersign.
    public var displayRows: [(label: String, value: String)] {
        var rows: [(String, String)] = []
        var rest = params
        if case .int(let cents)? = rest.first(where: { $0.key == "amount" })?.value,
           case .string("USD")? = rest.first(where: { $0.key == "currency" })?.value {
            rows.append(("Amount", formatUSD(cents: cents)))
            rest.removeAll { $0.key == "amount" || $0.key == "currency" }
        }
        for member in rest {
            rows.append((member.key.capitalizedFirst, displayText(member.value)))
        }
        return rows
    }

    /// Characters that look like ordinary letters but are not ("Сity Power"
    /// with a Cyrillic С) are a classic trick. Point them out.
    public var warnings: [String] {
        var found: [String] = []
        for member in params {
            if containsUnusualCharacters(member.value) {
                found.append("\(member.key.capitalizedFirst) contains characters outside plain English letters. Check it carefully.")
            }
        }
        return found
    }

    public func secondsLeft(now: Date = Date()) -> Int64 {
        expiresAt - Int64(now.timeIntervalSince1970)
    }
}

public func formatUSD(cents: Int64) -> String {
    let sign = cents < 0 ? "-" : ""
    let magnitude = cents.magnitude
    let formatter = NumberFormatter()
    formatter.numberStyle = .decimal
    formatter.groupingSeparator = ","
    formatter.usesGroupingSeparator = true
    formatter.locale = Locale(identifier: "en_US_POSIX")
    let dollars = formatter.string(from: NSNumber(value: magnitude / 100)) ?? String(magnitude / 100)
    return "\(sign)$\(dollars).\(String(format: "%02d", Int(magnitude % 100))) USD"
}

/// Must match key_id_for() in src/quantersign/keys.py.
public func keyID(algorithm: String, publicKey: Data) -> String {
    computeKeyID(algorithm: algorithm, publicKey: publicKey)
}

func computeKeyID(algorithm: String, publicKey: Data) -> String {
    var input = Data(algorithm.utf8)
    input.append(0)
    input.append(publicKey)
    return String(SHA256.hash(data: input).hexString.prefix(32))
}

/// Must match fingerprint() in src/quantersign/devices.py.
public func fingerprint(_ keyID: String) -> String {
    stride(from: 0, to: keyID.count, by: 4).map { i in
        let start = keyID.index(keyID.startIndex, offsetBy: i)
        let end = keyID.index(start, offsetBy: 4, limitedBy: keyID.endIndex) ?? keyID.endIndex
        return String(keyID[start..<end])
    }.joined(separator: " ")
}

private func displayText(_ value: JSONValue) -> String {
    if case .string(let s) = value { return s }
    return String(decoding: canonicalBytes(value), as: UTF8.self)
}

private func containsUnusualCharacters(_ value: JSONValue) -> Bool {
    switch value {
    case .string(let s): return s.unicodeScalars.contains { $0.value < 0x20 || $0.value > 0x7E }
    case .array(let items): return items.contains(where: containsUnusualCharacters)
    case .object(let members): return members.contains { containsUnusualCharacters($0.value) }
    default: return false
    }
}

extension Digest {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}

extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }
}
