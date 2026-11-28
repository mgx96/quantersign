// The signing key, created inside the Secure Enclave.
//
// The Secure Enclave is a separate security chip in every recent iPhone and
// Apple silicon Mac. The private key is born there and never leaves it, not
// even to the app. The app only holds an encrypted handle that works on this
// one device. Every signature needs Face ID or Touch ID, and the key stops
// working if someone adds a new face or fingerprint.

import CryptoKit
import Foundation
import LocalAuthentication

struct SecureEnclaveSigner: IntentSigner {
    private let handle: Data
    let publicKey: Data
    var isHardwareBacked: Bool { true }

    static func create() throws -> SecureEnclaveSigner {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &error
        ) else { throw error!.takeRetainedValue() as Error }
        let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: access)
        return SecureEnclaveSigner(handle: key.dataRepresentation, publicKey: key.publicKey.rawRepresentation)
    }

    init(handle: Data, publicKey: Data) {
        self.handle = handle
        self.publicKey = publicKey
    }

    var storedForm: Data { handle }

    func sign(_ message: Data, reason: String) async throws -> Data {
        let handle = self.handle
        // Face ID and Touch ID wait for you, so do it off the main thread.
        return try await Task.detached {
            let context = LAContext()
            context.localizedReason = reason
            let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: handle, authenticationContext: context)
            return try key.signature(for: message)
        }.value
    }
}
