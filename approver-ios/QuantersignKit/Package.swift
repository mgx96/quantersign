// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "QuantersignKit",
    platforms: [.iOS("26.0"), .macOS("26.0")],
    products: [.library(name: "QuantersignKit", targets: ["QuantersignKit"])],
    targets: [
        .target(name: "QuantersignKit"),
        .executableTarget(name: "qs-tool", dependencies: ["QuantersignKit"]),
        .testTarget(name: "QuantersignKitTests", dependencies: ["QuantersignKit"]),
    ]
)
