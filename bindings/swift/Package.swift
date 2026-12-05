// swift-tools-version:6.0
import PackageDescription
import Foundation

// build-native installs the static library here; the linker finds no shared one next to it.
let native = String(#filePath.dropLast("Package.swift".count)) + ".native/lib"

// FALCON_XCFRAMEWORK=1: CFalcon is CFalcon.xcframework in this directory (the release's, unzipped
// here) instead of the library of build-native, so that the package builds for iOS too; without
// falcon-bench, a command-line tool for macOS and Linux.
let xcframework = ProcessInfo.processInfo.environment["FALCON_XCFRAMEWORK"] == "1"

let package = Package(
    name: "Falcon",
    platforms: [.macOS(.v13), .iOS(.v14)],
    products: [.library(name: "Falcon", targets: ["Falcon"])],
    targets: (xcframework ? [] : [
        .executableTarget(name: "falcon-bench", dependencies: ["Falcon"], path: "Sources/FalconBench"),
    ]) + [
        xcframework ? .binaryTarget(name: "CFalcon", path: "CFalcon.xcframework") : .systemLibrary(name: "CFalcon"),
        .target(
            name: "Falcon",
            dependencies: ["CFalcon"],
            linkerSettings: (xcframework ? [] : [.unsafeFlags(["-L", native])]) + [
                .linkedLibrary("pthread", .when(platforms: [.linux])),
                .linkedLibrary("m", .when(platforms: [.linux])),
            ]
        ),
        .testTarget(name: "FalconTests", dependencies: ["Falcon"]),
    ]
)
