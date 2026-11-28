// A small command-line helper so the Python tests can check that the phone's
// Swift code and the Python code agree byte for byte.
//
//   qs-tool roundtrip   lines of base64 canonical JSON on stdin -> "ok" or "err ..." per line
//   qs-tool sign        {"id": ..., "kind": "intent"|"mandate", <kind>: base64} on stdin -> JSON with signature and rows

import Foundation
import QuantersignKit

func readStdin() -> String {
    String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
}

let command = CommandLine.arguments.dropFirst().first ?? ""
switch command {
case "roundtrip":
    for line in readStdin().split(separator: "\n") {
        guard let data = Data(base64Encoded: String(line)) else { print("err base64"); continue }
        do {
            _ = try parseCanonical(Array(data))
            print("ok")
        } catch {
            print("err \(error)")
        }
    }
case "sign":
    let input = try JSONSerialization.jsonObject(with: Data(readStdin().utf8)) as! [String: String]
    let kind = input["kind"] ?? "intent"
    let intent = try ApprovalItem(kind: kind, canonical: Array(Data(base64Encoded: input[kind]!)!), claimedID: input["id"]!).value
    let signer = try SoftwareSigner()
    let signature = try await signer.sign(intent.messageToSign, reason: intent.signingReason)
    let output: [String: Any] = [
        "public_key": signer.publicKey.base64EncodedString(),
        "signature": signature.base64EncodedString(),
        "key_id": signer.keyID,
        "fingerprint": fingerprint(signer.keyID),
        "rows": intent.displayRows.map { "\($0.label): \($0.value)" },
        "warnings": intent.warnings,
    ]
    print(String(decoding: try JSONSerialization.data(withJSONObject: output, options: [.sortedKeys]), as: UTF8.self))
default:
    FileHandle.standardError.write(Data("usage: qs-tool roundtrip|sign\n".utf8))
    exit(2)
}
