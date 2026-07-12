import Foundation
import XCTest

@testable import PRFWallet

final class CredentialRevokeClientTests: XCTestCase {
  func testTypedRevokeRequestAndResponseDescribeHistoricalCiphertextLimit() throws {
    let request = CredentialRevokeClient.request(
      reason: .deviceLost,
      expectedWalletVersion: 9
    )
    let payload = try request.serverPayloadData()
    let response = try CredentialRevokeClient.parseResponse(
      Data(
        """
        {"revoked":true,"credentialId":"cred_lost","rotationRecommended":true,"revocationLimitation":"server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients"}
        """.utf8
      ),
      expectedCredentialID: "cred_lost"
    )

    XCTAssertEqual(String(decoding: payload, as: UTF8.self), #"{"expectedWalletVersion":9,"reason":"device_lost"}"#)
    XCTAssertEqual(response.credentialID, "cred_lost")
    XCTAssertTrue(response.rotationRecommended)
    XCTAssertEqual(response.revocationLimitation, CredentialRevokeClient.revocationLimitation)
    XCTAssertNil(payload.range(of: Data("wallet plaintext".utf8)))
    XCTAssertNil(payload.range(of: Data(repeating: 0x44, count: 32)))
  }

  func testMalformedRevokeResponseFailsClosed() throws {
    XCTAssertThrowsError(
      try CredentialRevokeClient.parseResponse(
        Data(#"{"revoked":false,"credentialId":"cred_lost","rotationRecommended":true,"revocationLimitation":"server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients"}"#.utf8),
        expectedCredentialID: "cred_lost"
      )
    )
    XCTAssertThrowsError(
      try CredentialRevokeClient.parseResponse(
        Data(#"{"revoked":true,"credentialId":"other","rotationRecommended":true,"revocationLimitation":"server_revocation_prevents_future_unlock_responses_but_cannot_delete_ciphertext_already_downloaded_by_clients"}"#.utf8),
        expectedCredentialID: "cred_lost"
      )
    )
    XCTAssertThrowsError(
      try CredentialRevokeClient.parseResponse(
        Data(#"{"revoked":true,"credentialId":"cred_lost","rotationRecommended":true}"#.utf8),
        expectedCredentialID: "cred_lost"
      )
    )
  }
}
