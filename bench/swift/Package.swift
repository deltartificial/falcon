// swift-tools-version:6.0
import PackageDescription

// The Swift harness of docs/BENCH.md over the package of bindings/swift (run its build-native first).
let package = Package(
    name: "bench-swift",
    platforms: [.macOS(.v13)],
    dependencies: [.package(path: "../../bindings/swift")],
    targets: [
        .executableTarget(
            name: "bench-swift",
            dependencies: [.product(name: "Falcon", package: "swift")],
            path: "Sources"
        ),
    ],
    swiftLanguageModes: [.v5]
)
