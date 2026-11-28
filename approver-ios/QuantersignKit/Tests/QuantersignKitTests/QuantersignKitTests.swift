import Foundation
import Testing
@testable import QuantersignKit

private func bytes(_ s: String) -> [UInt8] { Array(s.utf8) }

@Test func canonicalRoundTrip() throws {
    let text = #"{"a":[1,-2,true,false,null],"b":"Malmö \"quoted\" \\ \n\t\u0001","c":{}}"#
    #expect(canonicalBytes(try parseCanonical(bytes(text))) == bytes(text))
}

@Test func rejectsNonCanonicalInput() {
    let bad = [
        #"{"b":1,"a":2}"#,        // keys out of order
        #"{"a":1,"a":2}"#,        // repeated key
        #"{"a": 1}"#,             // whitespace
        #"{"a":1.5}"#,            // decimal number
        #"{"a":1e3}"#,            // exponent
        #"{"a":01}"#,             // leading zero
        "{\"a\":\"\\" + "u0041\"}",  // needless escape of the letter A
        #"{"a":"\/"}"#,           // needless escape
        #"{"a":1}x"#,             // trailing bytes
        #"{"a":99999999999999999999}"#, // too large
    ]
    for text in bad {
        #expect(throws: CanonicalJSONError.self, "\(text)") { try parseCanonical(bytes(text)) }
    }
}

@Test func keysSortByCodePoint() {
    // Python puts "Z" (0x5A) before "a" (0x61) before "é" (0xE9).
    let value = JSONValue.object([.init(key: "é", value: .int(1)), .init(key: "a", value: .int(2)), .init(key: "Z", value: .int(3))])
    #expect(String(decoding: canonicalBytes(value), as: UTF8.self) == #"{"Z":3,"a":2,"é":1}"#)
}

@Test func formatsDollars() {
    #expect(formatUSD(cents: 10000) == "$100.00 USD")
    #expect(formatUSD(cents: 5_000_000) == "$50,000.00 USD")
    #expect(formatUSD(cents: 7) == "$0.07 USD")
    #expect(formatUSD(cents: -250) == "-$2.50 USD")
}

@Test func parsesPairingLink() {
    let link = PairingLink("quantersign://pair?relay=http%3A%2F%2F192.168.1.5%3A8788&code=abc123")
    #expect(link?.relay.absoluteString == "http://192.168.1.5:8788")
    #expect(link?.code == "abc123")
    #expect(PairingLink("https://evil.example/pair?code=x") == nil)
    #expect(PairingLink("quantersign://pair?relay=file%3A%2F%2F%2Fetc&code=x") == nil)
}

@Test func fingerprintGroupsOfFour() {
    #expect(fingerprint("92dd7eee574872e9") == "92dd 7eee 5748 72e9")
}

@Test func softwareSignatureVerifies() async throws {
    let signer = try SoftwareSigner()
    let message = Data("hello".utf8)
    let signature = try await signer.sign(message, reason: "test")
    let publicKey = try MLDSA65PublicKeyCheck(signer.publicKey)
    #expect(publicKey.verify(signature, message))
}

import CryptoKit
private struct MLDSA65PublicKeyCheck {
    let key: MLDSA65.PublicKey
    init(_ raw: Data) throws { key = try MLDSA65.PublicKey(rawRepresentation: raw) }
    func verify(_ signature: Data, _ message: Data) -> Bool { key.isValidSignature(signature, for: message) }
}
