import Foundation
import XCTest

@testable import PRFWallet

final class ServerVerifyPayloadBuilderForbiddenFieldsTests: XCTestCase {
  func testPrfResultsAndTheirValuesAreStripped() throws {
    let input = assertionJSON(
      extra:
        #""clientExtensionResults":{"prf":{"enabled":true,"results":{"first":"IOS_PRF_FIRST_SENTINEL","second":"IOS_PRF_SECOND_SENTINEL"}}}"#
    )

    let output = try ServerVerifyPayloadBuilder().build(from: input, ceremony: .assertion)
    let serialized = String(decoding: output, as: UTF8.self)
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: output) as? [String: Any])
    let extensions = try XCTUnwrap(json["clientExtensionResults"] as? [String: Any])
    let prf = try XCTUnwrap(extensions["prf"] as? [String: Any])

    XCTAssertEqual(prf["enabled"] as? Bool, true)
    XCTAssertNil(prf["results"])
    XCTAssertFalse(serialized.contains("IOS_PRF_FIRST_SENTINEL"))
    XCTAssertFalse(serialized.contains("IOS_PRF_SECOND_SENTINEL"))
    print("NATIVE_JSON_OBSERVABLE iOS forbidden: \(serialized)")
  }

  func testNormalizedForbiddenLocalSecretKeysAreRejectedAtAnyDepth() {
    let forbiddenKeys = [
      "prfOutput",
      "PRF-output",
      "prf_output_bytes",
      "kek",
      "K_E_K",
      "local-KEK",
      "walletDEK",
      "Wallet-DEK",
      "wallet_DEK_bytes",
      "plaintext",
      "plaintext-wallet",
      "walletPlaintext",
      "seed",
      "seed-words",
      "recoverySecret",
      "Recovery Secret",
      "recovery_secret_bytes",
    ]

    for key in forbiddenKeys {
      let input = assertionJSON(
        extra: #""metadata":{"nested":[{"\#(key)":"IOS_LOCAL_SECRET_SENTINEL"}]}"#)
      XCTAssertThrowsError(
        try ServerVerifyPayloadBuilder().build(from: input, ceremony: .assertion),
        "Expected rejection for \(key)"
      ) { error in
        guard case ServerVerifyPayloadError.forbiddenLocalSecret = error else {
          return XCTFail("Unexpected error for \(key): \(error)")
        }
      }
    }
  }

  func testForbiddenSecretInsidePrfResultsIsRejected() {
    let input = assertionJSON(
      extra:
        #""clientExtensionResults":{"prf":{"results":{"first":"safe-to-strip","kek":"IOS_KEK_SENTINEL"}}}"#
    )

    XCTAssertThrowsError(
      try ServerVerifyPayloadBuilder().build(from: input, ceremony: .assertion)
    ) { error in
      guard case ServerVerifyPayloadError.forbiddenLocalSecret = error else {
        return XCTFail("Unexpected error: \(error)")
      }
    }
  }

  func testUnknownFieldValueCannotEscapeTheAllowlist() throws {
    let input = assertionJSON(
      extra:
        #""telemetry":{"note":"IOS_UNKNOWN_SECRET_MARKER","deep":[{"value":"IOS_DEEP_MARKER"}]}"#
    )

    let output = try ServerVerifyPayloadBuilder().build(from: input, ceremony: .assertion)
    let serialized = String(decoding: output, as: UTF8.self)

    XCTAssertFalse(serialized.contains("IOS_UNKNOWN_SECRET_MARKER"))
    XCTAssertFalse(serialized.contains("IOS_DEEP_MARKER"))
  }

  func testMalformedNestedPrfExtensionIsRejected() {
    let input = assertionJSON(extra: #""clientExtensionResults":{"prf":[{"enabled":true}]}"#)

    XCTAssertThrowsError(
      try ServerVerifyPayloadBuilder().build(from: input, ceremony: .assertion)
    ) { error in
      guard case ServerVerifyPayloadError.invalidField("$.clientExtensionResults.prf") = error
      else {
        return XCTFail("Unexpected error: \(error)")
      }
    }
  }

  func testDuplicateKeyCannotHideForbiddenSecret() {
    let input = Data(
      #"""
      {
        "id":"AA",
        "rawId":"AA",
        "type":"public-key",
        "response":{"clientDataJSON":"AA","authenticatorData":"AA","signature":"AA"},
        "metadata":{"allowed":true},
        "metadata":{"kek":"IOS_DUPLICATE_SECRET_SENTINEL"}
      }
      """#.utf8
    )

    XCTAssertThrowsError(
      try ServerVerifyPayloadBuilder().build(from: input, ceremony: .assertion)
    ) { error in
      guard case ServerVerifyPayloadError.invalidJSON = error else {
        return XCTFail("Unexpected error: \(error)")
      }
    }
  }

  func testPublicKeyAlgorithmRejectsLossyOrNonCanonicalNumbers() {
    let invalidLiterals = [
      "18446744073709551609",
      "18446744073709551608",
      "9223372036854775808",
      "-9223372036854775809",
      "-9",
      "0",
      "7",
      "-7.0",
      "-8.0",
      "-7e0",
      "-8E+0",
      "-7.5",
      "true",
      "\"-7\"",
      "null",
    ]

    for literal in invalidLiterals {
      XCTAssertThrowsError(
        try ServerVerifyPayloadBuilder().build(
          from: registrationJSON(publicKeyAlgorithm: literal),
          ceremony: .registration
        ),
        "Expected publicKeyAlgorithm=\(literal) to be rejected"
      ) { error in
        guard case ServerVerifyPayloadError.invalidField("$.response.publicKeyAlgorithm") = error
        else {
          return XCTFail("Unexpected error for \(literal): \(error)")
        }
      }
    }
    print("NUMERIC_OVERFLOW_OBSERVABLE iOS rejected=\(invalidLiterals.count)")
  }

  func testPublicKeyAlgorithmRejectsDuplicateAndInvalidJSONNumbers() {
    let duplicate = Data(
      """
      {
        "id":"AA",
        "rawId":"AA",
        "type":"public-key",
        "response":{
          "clientDataJSON":"AA",
          "attestationObject":"AA",
          "publicKeyAlgorithm":-7,
          "publicKeyAlgorithm":-8
        }
      }
      """.utf8
    )
    let invalidInputs = [
      duplicate,
      registrationJSON(publicKeyAlgorithm: "NaN"),
      registrationJSON(publicKeyAlgorithm: "Infinity"),
      registrationJSON(publicKeyAlgorithm: "-Infinity"),
      registrationJSON(publicKeyAlgorithm: "-07"),
    ]

    for input in invalidInputs {
      XCTAssertThrowsError(
        try ServerVerifyPayloadBuilder().build(from: input, ceremony: .registration)
      ) { error in
        guard case ServerVerifyPayloadError.invalidJSON = error else {
          return XCTFail("Unexpected error: \(error)")
        }
      }
    }
  }

  private func assertionJSON(extra: String) -> Data {
    Data(
      """
      {
        "id":"AA",
        "rawId":"AA",
        "type":"public-key",
        "response":{"clientDataJSON":"AA","authenticatorData":"AA","signature":"AA"},
        \(extra)
      }
      """.utf8
    )
  }

  private func registrationJSON(publicKeyAlgorithm: String) -> Data {
    Data(
      """
      {
        "id":"AA",
        "rawId":"AA",
        "type":"public-key",
        "response":{
          "clientDataJSON":"AA",
          "attestationObject":"AA",
          "publicKeyAlgorithm":\(publicKeyAlgorithm)
        }
      }
      """.utf8
    )
  }
}
