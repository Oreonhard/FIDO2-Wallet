// swift-tools-version: 6.2

import Foundation
import PackageDescription

let packageDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let canonicalCryptoFixture =
  packageDirectory
  .appendingPathComponent("../../packages/protocol/fixtures/wallet-crypto-v1.json")
  .standardizedFileURL
let copiedCryptoFixture =
  packageDirectory
  .appendingPathComponent("PRFWalletTests/Resources/wallet-crypto-v1.json")
let canonicalCryptoFixtureData = try Data(contentsOf: canonicalCryptoFixture)
let copiedCryptoFixtureData = try Data(contentsOf: copiedCryptoFixture)
guard canonicalCryptoFixtureData == copiedCryptoFixtureData else {
  fatalError("wallet-crypto-v1.json test resource drifted from the protocol fixture")
}

let package = Package(
  name: "PRFWallet",
  platforms: [.iOS(.v18)],
  products: [
    .library(name: "PRFWallet", targets: ["PRFWallet"])
  ],
  targets: [
    .target(name: "PRFWallet", path: "PRFWallet"),
    .testTarget(
      name: "PRFWalletTests",
      dependencies: ["PRFWallet"],
      path: "PRFWalletTests",
      resources: [.copy("Resources/wallet-crypto-v1.json")]
    ),
  ],
  swiftLanguageModes: [.v6]
)
