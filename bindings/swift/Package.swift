// swift-tools-version:6.0
import PackageDescription

// build-native installs the static library here; the linker finds no shared one next to it.
let native = String(#filePath.dropLast("Package.swift".count)) + ".native/lib"

let package = Package(
    name: "Falcon",
    platforms: [.macOS(.v13)],
    products: [.library(name: "Falcon", targets: ["Falcon"])],
    targets: [
        .systemLibrary(name: "CFalcon"),
        .target(
            name: "Falcon",
            dependencies: ["CFalcon"],
            linkerSettings: [
                .unsafeFlags(["-L", native]),
                .linkedLibrary("pthread", .when(platforms: [.linux])),
                .linkedLibrary("m", .when(platforms: [.linux])),
            ]
        ),
        .executableTarget(name: "falcon-bench", dependencies: ["Falcon"], path: "Sources/FalconBench"),
        .testTarget(name: "FalconTests", dependencies: ["Falcon"]),
    ]
)
