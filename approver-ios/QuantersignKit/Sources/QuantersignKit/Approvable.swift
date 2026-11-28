// Anything the user can approve: one action (PendingIntent) or a standing
// permission (PendingMandate). Both are built only from the bytes they sign.

import Foundation

public protocol Approvable: Sendable {
    var id: String { get }
    var title: String { get }
    var subtitle: String { get }
    var displayRows: [(label: String, value: String)] { get }
    var warnings: [String] { get }
    /// Exactly what the Secure Enclave signs: a domain label plus the canonical bytes.
    var messageToSign: Data { get }
    /// What Face ID or Touch ID shows while asking.
    var signingReason: String { get }
    /// True for mandates: agents may act later without asking again.
    var isStanding: Bool { get }
    /// Seconds left to decide, or nil when there is no deadline.
    func decisionSecondsLeft(now: Date) -> Int64?
}

public struct ApprovalItem: Identifiable, Sendable {
    public let value: any Approvable
    public var id: String { value.id }

    public init(kind: String, canonical bytes: [UInt8], claimedID: String) throws {
        switch kind {
        case "intent": value = try PendingIntent(canonical: bytes, claimedID: claimedID)
        case "mandate": value = try PendingMandate(canonical: bytes, claimedID: claimedID)
        default: throw CanonicalJSONError.invalid("unknown kind of request")
        }
    }
}

extension PendingIntent: Approvable {
    public var title: String { displayRows.first?.value ?? action }
    public var subtitle: String { action }
    public var signingReason: String { "Approve " + displayRows.map(\.value).joined(separator: " to ") }
    public var isStanding: Bool { false }
    public func decisionSecondsLeft(now: Date) -> Int64? { secondsLeft(now: now) }
}
