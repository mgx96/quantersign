import LocalAuthentication
import SwiftUI

struct ContentView: View {
    @Environment(ApproverStore.self) private var store

    var body: some View {
        NavigationStack {
            Group {
                switch store.phase {
                case .unpaired: PairView()
                case .waitingForConfirmation: ConfirmView()
                case .paired: RequestsView()
                }
            }
            .safeAreaInset(edge: .bottom) {
                if let message = store.message {
                    Text(message)
                        .font(.footnote)
                        .padding(12)
                        .frame(maxWidth: .infinity)
                        .background(.orange.opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
                        .padding()
                }
            }
        }
        .task { await store.poll() }
    }
}

struct PairView: View {
    @Environment(ApproverStore.self) private var store
    @State private var link = ""

    var body: some View {
        VStack(spacing: 24) {
            Spacer()
            Image(systemName: "checkmark.shield")
                .font(.system(size: 64, weight: .light))
                .foregroundStyle(.tint)
            Text("Quantersign Approver")
                .font(.title2.bold())
            Text("Your AI agents can only act with your signature. Pair this \(deviceWord) with the computer that runs your agents.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 8) {
                Text("1. On your computer, run `quantersign pair`.")
                #if os(iOS)
                Text("2. Scan the QR code with the Camera app, or paste the link below.")
                #else
                Text("2. Copy the link it prints and paste it below.")
                #endif
            }
            .font(.callout)
            TextField("quantersign://pair?...", text: $link)
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
            Button("Pair") { store.handlePairingLink(link) }
                .buttonStyle(.borderedProminent)
                .disabled(link.isEmpty || store.busy)
            Spacer()
        }
        .padding(24)
    }
}

struct ConfirmView: View {
    @Environment(ApproverStore.self) private var store

    var body: some View {
        VStack(spacing: 24) {
            Spacer()
            Text("Compare fingerprints")
                .font(.title2.bold())
            Text("Your computer shows a fingerprint. It must match this one exactly. If it does, confirm on the computer.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            Text(fingerprint(store.keyID ?? ""))
                .font(.system(.title3, design: .monospaced).weight(.semibold))
                .multilineTextAlignment(.center)
                .padding()
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 12))
            KeyBadge()
            ProgressView("Waiting for your computer")
            Spacer()
            Button("Cancel", role: .destructive) { store.unpair() }
        }
        .padding(24)
    }
}

/// "phone" or "Mac", for on-screen text.
var deviceWord: String {
    #if os(macOS)
    "Mac"
    #else
    "phone"
    #endif
}

/// What this device calls its biometric sensor: Face ID, Touch ID or Optic ID.
var biometryName: String {
    let context = LAContext()
    _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    switch context.biometryType {
    case .faceID: return "Face ID"
    case .touchID: return "Touch ID"
    case .opticID: return "Optic ID"
    default: return "your passcode"
    }
}

struct KeyBadge: View {
    @Environment(ApproverStore.self) private var store

    var body: some View {
        Label(
            store.isHardwareBacked ? "ML-DSA-65 key in the Secure Enclave" : "Software key (simulator only, not secure)",
            systemImage: store.isHardwareBacked ? "cpu" : "exclamationmark.triangle"
        )
        .font(.footnote)
        .foregroundStyle(store.isHardwareBacked ? Color.secondary : Color.orange)
    }
}
