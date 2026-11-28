import SwiftUI

@main
struct ApproverApp: App {
    @State private var store = ApproverStore()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environment(store)
                // Scanning the pairing QR code with the Camera app opens this link.
                .onOpenURL { url in store.handlePairingLink(url.absoluteString) }
        }
        #if os(macOS)
        .defaultSize(width: 440, height: 680)
        .windowResizability(.contentMinSize)
        #endif
    }
}
