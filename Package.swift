// swift-tools-version:5.9
// The OpenPGP engine of DreaMail (rPGP behind a C interface) as a prebuilt,
// checksummed binary. Consumers pin this repository by commit; SwiftPM checks
// the zip against `checksum` on download.
//
// Release order (README, "Releasing"): the release workflow builds and
// publishes the zip and its SHA-256 under tag v<version>; then a commit sets
// `version` and `checksum` below to that release. Consumers pin that commit.
import PackageDescription

let version = "0.3.3"
let checksum = "4b2d84dbe71f2b5732d8248f8a60609dcc80510709fb3bff49a4681800fd3577"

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
