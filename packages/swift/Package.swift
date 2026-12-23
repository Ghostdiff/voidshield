// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "Voidshield",
    platforms: [
        .iOS(.v15),
        .macOS(.v13)
    ],
    products: [
        .library(name: "VoidshieldTransform", targets: ["VoidshieldTransform"]),
        .executable(name: "VoidshieldTool", targets: ["VoidshieldTool"]),
        .plugin(name: "VoidshieldBuildPlugin", targets: ["VoidshieldBuildPlugin"]),
    ],
    targets: [
        .target(name: "VoidshieldTransform"),
        .executableTarget(
            name: "VoidshieldTool",
            dependencies: ["VoidshieldTransform"]
        ),
        .plugin(
            name: "VoidshieldBuildPlugin",
            capability: .buildTool(),
            dependencies: ["VoidshieldTool"]
        ),
        .testTarget(
            name: "VoidshieldTransformTests",
            dependencies: ["VoidshieldTransform"]
        ),
    ]
)
