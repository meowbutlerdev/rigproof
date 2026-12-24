// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "RigProof",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "RigProofCore",
            targets: ["RigProofCore"]
        ),
        .executable(
            name: "rigproof",
            targets: ["rigproof"]
        ),
    ],
    targets: [
        .target(
            name: "RigProofCore",
            path: "Sources/RigProofCore"
        ),
        .executableTarget(
            name: "rigproof",
            dependencies: ["RigProofCore"],
            path: "Sources/rigproof"
        ),
        .testTarget(
            name: "RigProofTests",
            dependencies: ["RigProofCore"],
            path: "Tests/RigProofTests"
        ),
    ]
)
