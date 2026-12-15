// swift-tools-version:5.9
// The OpenPGP engine of DreaMail (rPGP behind a C interface) as a prebuilt,
// checksummed binary. Consumers pin this repository by commit; SwiftPM checks
// the zip against `checksum` on download.
//
// Release order (README, "Releasing"): the release workflow builds and
// publishes the zip and its SHA-256 under tag v<version>; then a commit sets
// `version` and `checksum` below to that release. Consumers pin that commit.
import PackageDescription

let version = "0.4.1"
let checksum = "1afec932c380e1763e765152d085d1f882f32b6e3298f7e26b73966268f97b3b"

let package = Package(
    name: "dreamail-openpgp",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "DreaMailRPGP", targets: ["DreaMailRPGP"]),
    ],
    targets: [
        .binaryTarget(
            name: "DreaMailRPGP",
            url: "https://github.com/dreamail-app/dreamail-openpgp/releases/download/v\(version)/DreaMailRPGP.xcframework.zip",
            checksum: checksum),
    ]
)
