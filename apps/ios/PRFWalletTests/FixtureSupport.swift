import Foundation
import XCTest

@testable import PRFWallet

struct WalletCryptoFixture: @unchecked Sendable {
  let root: [String: Any]
  let inputs: [String: Any]
  let expected: [String: Any]

  static func load(file: StaticString = #filePath, line: UInt = #line) throws -> Self {
    let resource = try XCTUnwrap(
      Bundle.module.url(forResource: "wallet-crypto-v1", withExtension: "json"),
      file: file,
      line: line
    )
    let data = try Data(contentsOf: resource)
    let root = try XCTUnwrap(
      JSONSerialization.jsonObject(with: data) as? [String: Any],
      file: file,
      line: line
    )
    return try Self(
      root: root,
      inputs: XCTUnwrap(root["inputs"] as? [String: Any], file: file, line: line),
      expected: XCTUnwrap(root["expected"] as? [String: Any], file: file, line: line)
    )
  }

  func string(_ source: [String: Any], _ key: String) throws -> String {
    try XCTUnwrap(source[key] as? String)
  }

  func int(_ source: [String: Any], _ key: String) throws -> Int {
    try XCTUnwrap(source[key] as? Int)
  }

  func data(_ source: [String: Any], _ key: String) throws -> Data {
    try WalletBase64URL.decode(string(source, key))
  }
}

actor RecordingWalletInitClient: WalletInitClient {
  private let fixture: WalletCryptoFixture
  private(set) var completedRequest: WalletCompleteRequest?
  private(set) var registrationPayload: Data?
  private(set) var selfTestPayload: Data?
  private(set) var unlockPayload: Data?
  private var unlockTamper: WalletUnlockTamper?
  private var unlockOverride: WalletCompleteRequest?

  init(fixture: WalletCryptoFixture) {
    self.fixture = fixture
  }

  func initializeWallet(_ request: WalletInitRequest) async throws -> WalletInitResponse {
    WalletInitResponse(
      walletID: try fixture.string(fixture.inputs, "wallet_id"),
      walletVersion: try fixture.int(fixture.inputs, "wallet_version"),
      serverRandom: try fixture.string(fixture.inputs, "server_random"),
      registrationOptionsJSON: Data(#"{"challenge":"AA"}"#.utf8)
    )
  }

  func verifyRegistration(
    walletID: String,
    deviceName: String,
    registrationPayload: Data,
    clientObservedPRFEnabled: Bool
  ) async throws -> WalletRegistrationVerifyResponse {
    self.registrationPayload = registrationPayload
    XCTAssertTrue(clientObservedPRFEnabled)
    return WalletRegistrationVerifyResponse(
      credentialID: try fixture.string(fixture.inputs, "credential_id"),
      registered: true
    )
  }

  func prfSelfTestOptions(walletID: String) async throws -> WalletPRFOptions {
    try fixtureOptions()
  }

  func verifyPRFSelfTest(
    walletID: String,
    credentialID: String,
    assertionPayload: Data
  ) async throws {
    self.selfTestPayload = assertionPayload
  }

  func completeWallet(
    walletID: String,
    request: WalletCompleteRequest
  ) async throws -> WalletCompleteResponse {
    completedRequest = request
    return WalletCompleteResponse(
      walletID: walletID, created: true, walletVersion: request.walletVersion)
  }

  func unlockOptions(walletID: String) async throws -> WalletPRFOptions {
    try fixtureOptions()
  }

  func verifyUnlock(
    walletID: String,
    credentialID: String,
    assertionPayload: Data
  ) async throws -> WalletUnlockResponse {
    self.unlockPayload = assertionPayload
    guard let request = completedRequest else {
      throw WalletCreateUnlockError.walletRecordMissing
    }
    let tampered = unlockOverride ?? unlockTamper?.apply(to: request) ?? request
    return WalletUnlockResponse(
      walletID: walletID,
      ciphertext: tampered,
      keyWrapping: tampered.keyWrapping
    )
  }

  func tamperNextUnlock(_ tamper: WalletUnlockTamper) {
    unlockTamper = tamper
  }

  func overrideNextUnlock(_ request: WalletCompleteRequest) {
    unlockOverride = request
  }

  private func fixtureOptions() throws -> WalletPRFOptions {
    let credentialID = try fixture.string(fixture.inputs, "credential_id")
    return WalletPRFOptions(
      challenge: "AA",
      allowCredentialIDs: [credentialID],
      userVerification: "required",
      prfInputsByCredential: [credentialID: try fixture.string(fixture.expected, "prf_input")]
    )
  }
}

struct FixturePasskeyProvider: PasskeyWalletProvider {
  let credentialID: String
  let prfOutput: Data

  func register(optionsJSON: Data) async throws -> PasskeyRegistrationResult {
    PasskeyRegistrationResult(
      credentialID: credentialID,
      clientObservedPRFEnabled: true,
      credentialJSON: Data(
        """
        {
          "id":"\(credentialID)",
          "rawId":"\(credentialID)",
          "type":"public-key",
          "authenticatorAttachment":"platform",
          "response":{
            "clientDataJSON":"AA",
            "attestationObject":"AA",
            "publicKeyAlgorithm":-7
          },
          "clientExtensionResults":{"prf":{"enabled":true}}
        }
        """.utf8
      )
    )
  }

  func assertPRF(options: WalletPRFOptions) async throws -> PasskeyPRFAssertionResult {
    guard let prfInput = options.prfInputsByCredential[credentialID] else {
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
    return PasskeyPRFAssertionResult(
      credentialID: credentialID,
      prfInput: try WalletBase64URL.decode(prfInput),
      localPRFOutput: prfOutput,
      assertionJSON: Data(
        """
        {
          "id":"\(credentialID)",
          "rawId":"\(credentialID)",
          "type":"public-key",
          "response":{
            "clientDataJSON":"AA",
            "authenticatorData":"AA",
            "signature":"AA"
          },
          "clientExtensionResults":{
            "prf":{"enabled":true,"results":{"first":"IOS_LOCAL_PRF_RESULT_MUST_NOT_ESCAPE"}}
          }
        }
        """.utf8
      )
    )
  }

  func deriveLocalKey(
    for request: PasskeyPRFRequest,
    parameters: PRFKeyDerivationParameters
  ) async throws -> LocalDerivedKey {
    guard request.credentialID == credentialID else {
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
    return try PRFLocalKeyDerivation.derive(prfOutput: prfOutput, parameters: parameters)
  }
}

actor MemoryWalletPersistence: WalletEncryptedPersistence {
  private var records: [String: WalletEncryptedRecord] = [:]

  func save(_ record: WalletEncryptedRecord) async throws {
    records[record.walletID] = record
  }

  func load(walletID: String) async throws -> WalletEncryptedRecord {
    guard let record = records[walletID] else {
      throw WalletCreateUnlockError.walletRecordMissing
    }
    return record
  }
}

actor MemoryWalletVersionStore: WalletVersionStore {
  private var versions: [String: Int] = [:]

  func lastSeenWalletVersion(walletID: String) async throws -> Int? {
    versions[walletID]
  }

  func storeLastSeenWalletVersion(_ version: Int, walletID: String) async throws {
    versions[walletID] = version
  }
}
