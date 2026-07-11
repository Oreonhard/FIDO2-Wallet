import Foundation
import XCTest

@testable import PRFWallet

final class ServerVerifyPayloadBuilderHappyTests: XCTestCase {
  func testRegistrationUsesOnlyAllowedWebAuthnFields() throws {
    let input = Data(
      #"""
      {
        "id":"AA",
        "rawId":"AA",
        "type":"public-key",
        "authenticatorAttachment":"platform",
        "response":{
          "clientDataJSON":"AA",
          "attestationObject":"AA",
          "authenticatorData":"AA",
          "transports":["internal"],
          "publicKey":"AA",
          "publicKeyAlgorithm":-7,
          "ignoredResponseField":"IOS_UNKNOWN_RESPONSE_SENTINEL"
        },
        "clientExtensionResults":{
          "credProps":{"rk":true,"ignored":true},
          "hmacCreateSecret":false,
          "largeBlob":{"supported":true,"ignored":true},
          "prf":{"enabled":true,"ignored":true},
          "ignoredExtension":"IOS_UNKNOWN_EXTENSION_SENTINEL"
        },
        "ignoredTopLevel":"IOS_UNKNOWN_TOP_SENTINEL"
      }
      """#.utf8
    )

    let output = try ServerVerifyPayloadBuilder().build(from: input, ceremony: .registration)
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: output) as? [String: Any])
    let response = try XCTUnwrap(json["response"] as? [String: Any])
    let extensions = try XCTUnwrap(json["clientExtensionResults"] as? [String: Any])
    let prf = try XCTUnwrap(extensions["prf"] as? [String: Any])

    XCTAssertEqual(json["id"] as? String, "AA")
    XCTAssertEqual(json["rawId"] as? String, "AA")
    XCTAssertEqual(json["type"] as? String, "public-key")
    XCTAssertEqual(response["attestationObject"] as? String, "AA")
    XCTAssertEqual(response["publicKeyAlgorithm"] as? Int, -7)
    XCTAssertEqual(prf["enabled"] as? Bool, true)
    XCTAssertNil(json["ignoredTopLevel"])
    XCTAssertNil(response["ignoredResponseField"])
    XCTAssertNil(extensions["ignoredExtension"])
    XCTAssertNil(prf["ignored"])

    let serialized = String(decoding: output, as: UTF8.self)
    XCTAssertFalse(serialized.contains("IOS_UNKNOWN"))
    print("NATIVE_JSON_OBSERVABLE iOS registration: \(serialized)")
  }

  func testAssertionUsesOnlyAllowedWebAuthnFields() throws {
    let input = Data(
      #"""
      {
        "id":"AQ",
        "rawId":"AQ",
        "type":"public-key",
        "response":{
          "clientDataJSON":"AA",
          "authenticatorData":"AA",
          "signature":"AA",
          "userHandle":"AA",
          "attestationObject":"IOS_WRONG_CEREMONY_SENTINEL"
        },
        "clientExtensionResults":{
          "appid":false,
          "appidExclude":false,
          "prf":{"enabled":true}
        }
      }
      """#.utf8
    )

    let output = try ServerVerifyPayloadBuilder().build(from: input, ceremony: .assertion)
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: output) as? [String: Any])
    let response = try XCTUnwrap(json["response"] as? [String: Any])

    XCTAssertEqual(response["signature"] as? String, "AA")
    XCTAssertEqual(response["userHandle"] as? String, "AA")
    XCTAssertNil(response["attestationObject"])
    XCTAssertFalse(String(decoding: output, as: UTF8.self).contains("IOS_WRONG_CEREMONY_SENTINEL"))
  }

  func testRegistrationAcceptsExactSupportedIntegerAlgorithms() throws {
    for algorithm in [-7, -8] {
      let input = Data(
        """
        {
          "id":"AA",
          "rawId":"AA",
          "type":"public-key",
          "response":{
            "clientDataJSON":"AA",
            "attestationObject":"AA",
            "publicKeyAlgorithm":\(algorithm)
          }
        }
        """.utf8
      )
      let output = try ServerVerifyPayloadBuilder().build(from: input, ceremony: .registration)
      let root = try XCTUnwrap(JSONSerialization.jsonObject(with: output) as? [String: Any])
      let response = try XCTUnwrap(root["response"] as? [String: Any])
      XCTAssertEqual(response["publicKeyAlgorithm"] as? Int, algorithm)
    }
  }
}
