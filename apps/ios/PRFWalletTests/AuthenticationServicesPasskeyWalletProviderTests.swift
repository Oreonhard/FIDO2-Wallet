import AuthenticationServices
import Foundation
import XCTest

@testable import PRFWallet

@available(iOS 18.0, macOS 15.0, *)
@MainActor
final class AuthenticationServicesPasskeyWalletProviderTests: XCTestCase {
  func testAssertionRequestPreservesChallengeRpCredentialPRFMappingAndUserVerification()
    throws
  {
    let credentialID = Data([0xC1, 0xED])
    let prfInput = Data(repeating: 0xA7, count: 32)
    let provider = AuthenticationServicesPasskeyWalletProvider(
      relyingPartyIdentifier: "wallet.example.com"
    )
    let options = WalletPRFOptions(
      challenge: WalletBase64URL.encode(Data([0xC0, 0xFF, 0xEE])),
      allowCredentialIDs: [WalletBase64URL.encode(credentialID)],
      userVerification: "required",
      prfInputsByCredential: [
        WalletBase64URL.encode(credentialID): WalletBase64URL.encode(prfInput)
      ]
    )

    let request = try provider.makeAssertionRequest(options: options)
    let descriptor = try XCTUnwrap(request.allowedCredentials.first)
    let prfValues = try XCTUnwrap(request.prf?.perCredentialInputValues?[credentialID])

    XCTAssertEqual(request.challenge, Data([0xC0, 0xFF, 0xEE]))
    XCTAssertEqual(request.relyingPartyIdentifier, "wallet.example.com")
    XCTAssertEqual(descriptor.credentialID, credentialID)
    XCTAssertEqual(prfValues.saltInput1, prfInput)
    XCTAssertNil(prfValues.saltInput2)
    XCTAssertEqual(request.userVerificationPreference, .required)
  }

  func testRegistrationRequestChecksPRFSupportWithoutLeakingOutputs() throws {
    let provider = AuthenticationServicesPasskeyWalletProvider(
      relyingPartyIdentifier: "wallet.example.com"
    )
    let request = try provider.makeRegistrationRequest(
      optionsJSON: Data(
        """
        {
          "challenge":"AQID",
          "user":{"id":"BAUG","name":"ios-user"}
        }
        """.utf8
      )
    )

    XCTAssertEqual(request.challenge, Data([0x01, 0x02, 0x03]))
    XCTAssertEqual(request.relyingPartyIdentifier, "wallet.example.com")
    XCTAssertEqual(request.userID, Data([0x04, 0x05, 0x06]))
    XCTAssertEqual(request.name, "ios-user")
    XCTAssertEqual(request.prf?.shouldCheckForSupport, true)
    XCTAssertNil(request.prf?.inputValues)
  }
}
