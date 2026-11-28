// The app's state: pairing, the list of pending requests, and approving.

import CryptoKit
import Foundation
import Observation
#if canImport(UIKit)
import UIKit
#endif

@MainActor
@Observable
final class ApproverStore {
    enum Phase: Equatable { case unpaired, waitingForConfirmation, paired }

    private(set) var phase: Phase = .unpaired
    private(set) var requests: [PendingIntent] = []
    private(set) var keyID: String?
    private(set) var isHardwareBacked = false
    var message: String?
    var busy = false

    private var signer: (any IntentSigner)?
    private var relay: RelayClient?

    private enum Saved {
        static let relayURL = "relay-url"
        static let token = "device-token"
        static let enclaveHandle = "enclave-key"
        static let enclavePublicKey = "enclave-public-key"
        static let softwareSeed = "software-key-seed"
        static let confirmed = "confirmed"
    }

    init() {
        restore()
    }

    static var deviceName: String {
        #if os(macOS)
        Host.current().localizedName ?? "Mac"
        #else
        UIDevice.current.name
        #endif
    }

    // MARK: Pairing

    func handlePairingLink(_ text: String) {
        guard let link = PairingLink(text) else {
            message = "That is not a Quantersign pairing link."
            return
        }
        Task { await pair(link) }
    }

    private func pair(_ link: PairingLink) async {
        busy = true
        defer { busy = false }
        do {
            let signer = try makeSigner()
            let client = RelayClient(base: link.relay, token: nil)
            let (token, serverKeyID) = try await client.pair(
                code: link.code, name: Self.deviceName, publicKey: signer.publicKey)
            guard serverKeyID == signer.keyID else {
                message = "The computer computed a different key id. Not pairing."
                return
            }
            try Keychain.save(Data(token.utf8), for: Saved.token)
            UserDefaults.standard.set(link.relay.absoluteString, forKey: Saved.relayURL)
            UserDefaults.standard.set(false, forKey: Saved.confirmed)
            self.signer = signer
            self.relay = RelayClient(base: link.relay, token: token)
            self.keyID = signer.keyID
            self.isHardwareBacked = signer.isHardwareBacked
            self.phase = .waitingForConfirmation
            message = nil
        } catch {
            message = "Pairing failed: \(error)"
        }
    }

    /// A new key for every pairing. In the Secure Enclave when the device has one.
    private func makeSigner() throws -> any IntentSigner {
        forgetKeys()
        if SecureEnclave.isAvailable {
            let signer = try SecureEnclaveSigner.create()
            try Keychain.save(signer.storedForm, for: Saved.enclaveHandle)
            try Keychain.save(signer.publicKey, for: Saved.enclavePublicKey)
            return signer
        }
        // The simulator has no Secure Enclave. Use a software key and say so on screen.
        let signer = try SoftwareSigner()
        try Keychain.save(signer.seed, for: Saved.softwareSeed)
        return signer
    }

    func unpair() {
        forgetKeys()
        Keychain.delete(Saved.token)
        UserDefaults.standard.removeObject(forKey: Saved.relayURL)
        UserDefaults.standard.removeObject(forKey: Saved.confirmed)
        signer = nil
        relay = nil
        keyID = nil
        requests = []
        phase = .unpaired
    }

    private func forgetKeys() {
        Keychain.delete(Saved.enclaveHandle)
        Keychain.delete(Saved.enclavePublicKey)
        Keychain.delete(Saved.softwareSeed)
    }

    private func restore() {
        guard let url = UserDefaults.standard.string(forKey: Saved.relayURL).flatMap(URL.init(string:)),
              let token = Keychain.load(Saved.token).map({ String(decoding: $0, as: UTF8.self) })
        else { return }
        if let handle = Keychain.load(Saved.enclaveHandle), let publicKey = Keychain.load(Saved.enclavePublicKey) {
            signer = SecureEnclaveSigner(handle: handle, publicKey: publicKey)
        } else if let seed = Keychain.load(Saved.softwareSeed) {
            signer = try? SoftwareSigner(seed: seed)
        }
        guard let signer else { return }
        relay = RelayClient(base: url, token: token)
        keyID = signer.keyID
        isHardwareBacked = signer.isHardwareBacked
        phase = UserDefaults.standard.bool(forKey: Saved.confirmed) ? .paired : .waitingForConfirmation
    }

    // MARK: Polling

    /// Runs while the app is on screen.
    func poll() async {
        while !Task.isCancelled {
            await refresh()
            try? await Task.sleep(for: .seconds(2))
        }
    }

    func refresh() async {
        guard let relay else { return }
        do {
            switch phase {
            case .unpaired:
                return
            case .waitingForConfirmation:
                if try await relay.status() == "confirmed" {
                    UserDefaults.standard.set(true, forKey: Saved.confirmed)
                    phase = .paired
                }
            case .paired:
                let fresh = try await relay.pending()
                // Anything the phone cannot read with certainty is left out, never shown half-parsed.
                requests = fresh.compactMap { try? PendingIntent(canonical: Array($0.intent), claimedID: $0.id) }
                    .filter { $0.secondsLeft() > 0 }
                if message?.hasPrefix("Cannot reach") == true { message = nil }
            }
        } catch RelayError.server(401, _) where phase == .paired {
            message = "The computer no longer trusts this \(deviceWord). Pair again."
            unpair()
        } catch {
            message = "Cannot reach your computer. Is `quantersign relay` running on the same Wi-Fi?"
        }
    }

    // MARK: Deciding

    func approve(_ intent: PendingIntent) async -> Bool {
        guard let signer, let relay else { return false }
        busy = true
        defer { busy = false }
        do {
            let summary = intent.displayRows.map(\.value).joined(separator: " to ")
            let signature = try await signer.sign(intent.messageToSign, reason: "Approve \(summary)")
            try await relay.approve(id: intent.id, signature: signature)
            requests.removeAll { $0.id == intent.id }
            return true
        } catch {
            message = "Not approved: \(error.localizedDescription)"
            return false
        }
    }

    func reject(_ intent: PendingIntent) async {
        guard let relay else { return }
        do {
            try await relay.reject(id: intent.id)
            requests.removeAll { $0.id == intent.id }
        } catch {
            message = "Could not reject: \(error)"
        }
    }
}
