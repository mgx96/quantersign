// Talks to `quantersign relay` on your computer.

import Foundation

public struct PairingLink: Equatable, Sendable {
    public let relay: URL
    public let code: String

    /// quantersign://pair?relay=http%3A%2F%2F192.168.1.5%3A8788&code=...
    public init?(_ text: String) {
        guard let components = URLComponents(string: text.trimmingCharacters(in: .whitespacesAndNewlines)),
              components.scheme == "quantersign", components.host == "pair",
              let relayText = components.queryItems?.first(where: { $0.name == "relay" })?.value,
              let relay = URL(string: relayText), ["http", "https"].contains(relay.scheme ?? ""),
              let code = components.queryItems?.first(where: { $0.name == "code" })?.value, !code.isEmpty
        else { return nil }
        self.relay = relay
        self.code = code
    }
}

public enum RelayError: Error, CustomStringConvertible {
    case server(Int, String)
    case badResponse

    public var description: String {
        switch self {
        case .server(let status, let message): return "Relay said \(status): \(message)"
        case .badResponse: return "The relay sent something unexpected."
        }
    }
}

public struct RelayRequest: Sendable {
    public let id: String
    public let kind: String   // "intent" or "mandate"
    public let payload: Data  // the canonical bytes to show and sign
}

public struct RelayClient: Sendable {
    public let base: URL
    public let token: String?

    public init(base: URL, token: String?) {
        self.base = base
        self.token = token
    }

    public func pair(code: String, name: String, publicKey: Data) async throws -> (token: String, keyID: String) {
        let json = try await send("POST", "v1/pair", [
            "code": code, "name": name, "algorithm": phoneAlgorithm,
            "public_key": publicKey.base64EncodedString(),
        ])
        guard let token = json["token"] as? String, let keyID = json["key_id"] as? String else {
            throw RelayError.badResponse
        }
        return (token, keyID)
    }

    public func status() async throws -> String {
        guard let status = try await send("GET", "v1/device")["status"] as? String else { throw RelayError.badResponse }
        return status
    }

    public func pending() async throws -> [RelayRequest] {
        guard let list = try await send("GET", "v1/pending")["requests"] as? [[String: Any]] else {
            throw RelayError.badResponse
        }
        return list.compactMap { item in
            let kind = item["kind"] as? String ?? "intent"
            guard let id = item["id"] as? String, let b64 = item[kind] as? String,
                  let data = Data(base64Encoded: b64) else { return nil }
            return RelayRequest(id: id, kind: kind, payload: data)
        }
    }

    public func approve(id: String, signature: Data) async throws {
        _ = try await send("POST", "v1/approve", ["id": id, "signature": signature.base64EncodedString()])
    }

    public func reject(id: String) async throws {
        _ = try await send("POST", "v1/reject", ["id": id])
    }

    private func send(_ method: String, _ path: String, _ body: [String: String]? = nil) async throws -> [String: Any] {
        var request = URLRequest(url: base.appending(path: path))
        request.httpMethod = method
        request.timeoutInterval = 10
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, response) = try await URLSession.shared.data(for: request)
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard let http = response as? HTTPURLResponse else { throw RelayError.badResponse }
        guard http.statusCode == 200 else {
            throw RelayError.server(http.statusCode, json["error"] as? String ?? "error")
        }
        return json
    }
}
