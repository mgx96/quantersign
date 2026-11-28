// Something that can sign with ML-DSA-65: the Secure Enclave on a real
// iPhone, or a software key in the simulator and in tests.

import CryptoKit
import Foundation

public let phoneAlgorithm = "ML-DSA-65"

public protocol IntentSigner: Sendable {
    var publicKey: Data { get }
    var isHardwareBacked: Bool { get }
    /// `reason` is the text Face ID shows, for example "Approve $100.00 USD to City Power".
    func sign(_ message: Data, reason: String) async throws -> Data
}

extension IntentSigner {
    public var keyID: String { computeKeyID(algorithm: phoneAlgorithm, publicKey: publicKey) }
}

/// A key held in ordinary memory. For tests and the simulator only.
public struct SoftwareSigner: IntentSigner {
    private let key: MLDSA65.PrivateKey

    public init() throws { key = try MLDSA65.PrivateKey() }
    public init(seed: Data) throws { key = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil) }

    public var seed: Data { key.seedRepresentation }
    public var publicKey: Data { key.publicKey.rawRepresentation }
    public var isHardwareBacked: Bool { false }

    public func sign(_ message: Data, reason: String) async throws -> Data {
        try key.signature(for: message)
    }
}
