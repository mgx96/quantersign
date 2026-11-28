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
                ForEach(store.requests) { item in
                    NavigationLink(value: item.id) {
                        HStack(spacing: 12) {
                            Image(systemName: item.value.isStanding ? "infinity.circle" : "arrow.up.right.circle")
                                .font(.title2)
                                .foregroundStyle(item.value.isStanding ? Color.orange : Color.accentColor)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(item.value.title).font(.headline)
                                Text(item.value.subtitle).font(.caption).foregroundStyle(.secondary)
                            }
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
            if let item = store.requests.first(where: { $0.id == id }) {
                RequestDetailView(item: item.value)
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
    let item: any Approvable

    var body: some View {
        List {
            Section(item.isStanding ? "Standing permission" : "Your agent wants to") {
                if let intent = item as? PendingIntent {
                    LabeledContent("Action", value: intent.action)
                }
                ForEach(Array(item.displayRows.enumerated()), id: \.offset) { _, row in
                    LabeledContent(row.label) {
                        Text(row.value).font(.body.weight(.semibold)).textSelection(.enabled)
                    }
                }
            }
            if !item.warnings.isEmpty {
                Section {
                    ForEach(item.warnings, id: \.self) { warning in
                        Label(warning, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                }
            }
            Section("Details") {
                if let intent = item as? PendingIntent {
                    LabeledContent("Only for", value: intent.audience)
                }
                if item.decisionSecondsLeft(now: .now) != nil {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let left = item.decisionSecondsLeft(now: context.date) ?? 0
                        LabeledContent("Expires", value: left > 0 ? "in \(left) s" : "expired")
                    }
                }
                LabeledContent("Request", value: item.id).font(.caption.monospaced())
            }
            Section {
                Button {
                    Task { if await store.approve(item) { dismiss() } }
                } label: {
                    Label(item.isStanding ? "Allow with \(biometryName)" : "Approve with \(biometryName)",
                          systemImage: biometryName == "Touch ID" ? "touchid" : "faceid")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(item.isStanding ? .orange : .accentColor)
                .disabled(store.busy)
                Button("Reject", role: .destructive) {
                    Task { await store.reject(item); dismiss() }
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
