import CryptoKit
import Foundation
import XCTest

@testable import PRFWallet

final class WalletCryptoVectorFixtureTests: XCTestCase {
  func testWalletCryptoV1FixtureOutputsThroughLocalDerivation() async throws {
    let resource = try XCTUnwrap(
      Bundle.module.url(forResource: "wallet-crypto-v1", withExtension: "json")
    )
    let data = try Data(contentsOf: resource)
    XCTAssertEqual(
      sha256Hex(data), "7384e0a7e68b575917be05c1fb1e6921cb5b7a741eb8b1a2a8461c085649af2b")

    let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let semantics = try object(root, key: "semantics")
    let inputs = try object(root, key: "inputs")
    let expected = try object(root, key: "expected")
    XCTAssertEqual(root["fixture_version"] as? Int, 1)
    XCTAssertEqual(semantics["binary_encoding"] as? String, "base64url-no-pad")
    XCTAssertEqual(semantics["aes_gcm_tag_bytes"] as? Int, 16)
    XCTAssertEqual(semantics["nonce_bytes"] as? Int, 12)

    let prfOutput = try decode(inputs, key: "prf_output")
    let salt = try decode(expected, key: "hkdf_salt")
    let expectedKey = try decode(expected, key: "kek")
    let wrappedDek = try decode(expected, key: "wrapped_dek")
    XCTAssertEqual(prfOutput.count, 32)
    XCTAssertEqual(salt.count, 32)
    XCTAssertEqual(expectedKey.count, 32)
    XCTAssertEqual(wrappedDek.count, 48)
    XCTAssertEqual(try decode(inputs, key: "blob_nonce").count, 12)
    XCTAssertEqual(try decode(inputs, key: "wrap_nonce").count, 12)
    XCTAssertGreaterThan(try decode(expected, key: "encrypted_wallet_blob").count, 16)

    let provider = FakePasskeyPRFProvider(fixtureOutput: prfOutput)
    let request = PasskeyPRFRequest(
      credentialID: try string(inputs, key: "credential_id"),
      input: try decode(expected, key: "prf_input")
    )
    let info = Data(try string(expected, key: "kdf_info").utf8)
    let key = try await provider.deriveLocalKey(
      for: request,
      parameters: PRFKeyDerivationParameters(salt: salt, info: info)
    )
    let proof = Data("wallet-crypto-v1-local-proof".utf8)
    let expectedAuthentication = Data(
      HMAC<SHA256>.authenticationCode(for: proof, using: SymmetricKey(data: expectedKey))
    )
    XCTAssertEqual(try key.authenticate(proof), expectedAuthentication)
    print("CRYPTO_VECTOR_OBSERVABLE iOS sha256=7384e0a7 wrappedDekBytes=\(wrappedDek.count)")
  }

  private func object(_ source: [String: Any], key: String) throws -> [String: Any] {
    try XCTUnwrap(source[key] as? [String: Any])
  }

  private func string(_ source: [String: Any], key: String) throws -> String {
    try XCTUnwrap(source[key] as? String)
  }

  private func decode(_ source: [String: Any], key: String) throws -> Data {
    var encoded = try string(source, key: key)
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    encoded += String(repeating: "=", count: (4 - encoded.count % 4) % 4)
    return try XCTUnwrap(Data(base64Encoded: encoded))
  }

  private func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }
}
