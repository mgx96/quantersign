import SwiftUI

struct RequestsView: View {
    @Environment(ApproverStore.self) private var store

    var body: some View {
        List {
            Section("Waiting for you") {
                if store.requests.isEmpty {
                    Text("Nothing to approve. When an agent asks to act for you, the request appears here.")
                        .foregroundStyle(.secondary)
                }
                ForEach(store.requests) { intent in
                    NavigationLink(value: intent.id) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(intent.displayRows.first?.value ?? intent.action).font(.headline)
                            Text(intent.action).font(.caption).foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            Section("This \(deviceWord)") {
                KeyBadge()
                Text("Key \(fingerprint(store.keyID ?? ""))").font(.caption.monospaced()).foregroundStyle(.secondary)
                Button("Unpair this \(deviceWord)", role: .destructive) { store.unpair() }
            }
        }
        // Keep the newest requests in view when the list grows.
        .defaultScrollAnchor(.top)
        .navigationTitle("Approvals")
        .navigationDestination(for: String.self) { id in
            if let intent = store.requests.first(where: { $0.id == id }) {
                RequestDetailView(intent: intent)
            } else {
                ContentUnavailableView("Already handled or expired", systemImage: "clock")
            }
        }
        .refreshable { await store.refresh() }
    }
}

struct RequestDetailView: View {
    @Environment(ApproverStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    let intent: PendingIntent

    var body: some View {
        List {
            Section("Your agent wants to") {
                LabeledContent("Action", value: intent.action)
                ForEach(Array(intent.displayRows.enumerated()), id: \.offset) { _, row in
                    LabeledContent(row.label) {
                        Text(row.value).font(.body.weight(.semibold)).textSelection(.enabled)
                    }
                }
            }
            if !intent.warnings.isEmpty {
                Section {
                    ForEach(intent.warnings, id: \.self) { warning in
                        Label(warning, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                }
            }
            Section("Details") {
                LabeledContent("Only for", value: intent.audience)
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let left = intent.secondsLeft(now: context.date)
                    LabeledContent("Expires", value: left > 0 ? "in \(left) s" : "expired")
                }
                LabeledContent("Request", value: intent.id).font(.caption.monospaced())
            }
            Section {
                Button {
                    Task { if await store.approve(intent) { dismiss() } }
                } label: {
                    Label("Approve with \(biometryName)", systemImage: biometryName == "Touch ID" ? "touchid" : "faceid")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.busy)
                Button("Reject", role: .destructive) {
                    Task { await store.reject(intent); dismiss() }
                }
                .frame(maxWidth: .infinity)
            }
            .listRowBackground(Color.clear)
        }
        .navigationTitle("Review")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}
