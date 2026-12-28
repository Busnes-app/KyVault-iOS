// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "VaultKit",
    platforms: [.iOS(.v26), .macOS(.v26)],
    products: [.library(name: "VaultKit", targets: ["VaultKit"])],
    targets: [
        .target(
            name: "CArgon2", exclude: ["LICENSE"],
            cSettings: [.define("ARGON2_NO_THREADS"), .unsafeFlags(["-O3"])]
        ),
        .target(name: "VaultKit", dependencies: ["CArgon2"], resources: [.process("Resources")]),
        .testTarget(name: "VaultKitTests", dependencies: ["VaultKit"], resources: [.copy("Vectors")]),
    ]
)
