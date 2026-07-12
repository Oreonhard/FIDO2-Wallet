import Foundation

public enum WalletCreateUnlockError: Error, Equatable, Sendable {
  case invalidRandomLength
  case invalidKeyLength
  case invalidCiphertextLength
  case cryptoFailed
  case credentialMappingMismatch
  case missingPRFResult
  case rollbackDetected
  case walletRecordMissing
  case keychainFailed(OSStatus)
}

public struct WalletInitRequest: Sendable {
  public let purpose: String
  public let deviceName: String

  public init(purpose: String = "wallet_create", deviceName: String) {
    self.purpose = purpose
    self.deviceName = deviceName
  }
}

public struct WalletInitResponse: Sendable {
  public let walletID: String
  public let walletVersion: Int
  public let serverRandom: String
  public let registrationOptionsJSON: Data

  public init(
    walletID: String,
    walletVersion: Int,
    serverRandom: String,
    registrationOptionsJSON: Data
  ) {
    self.walletID = walletID
    self.walletVersion = walletVersion
    self.serverRandom = serverRandom
    self.registrationOptionsJSON = registrationOptionsJSON
  }
}

public struct WalletRegistrationVerifyResponse: Sendable {
  public let credentialID: String
  public let registered: Bool

  public init(credentialID: String, registered: Bool) {
    self.credentialID = credentialID
    self.registered = registered
  }
}

public struct WalletPRFOptions: Sendable {
  public let challenge: String
  public let allowCredentialIDs: [String]
  public let userVerification: String
  public let prfInputsByCredential: [String: String]

  public init(
    challenge: String,
    allowCredentialIDs: [String],
    userVerification: String,
    prfInputsByCredential: [String: String]
  ) {
    self.challenge = challenge
    self.allowCredentialIDs = allowCredentialIDs
    self.userVerification = userVerification
    self.prfInputsByCredential = prfInputsByCredential
  }
}

public struct PasskeyRegistrationResult: Sendable {
  public let credentialID: String
  public let clientObservedPRFEnabled: Bool
  public let credentialJSON: Data

  public init(credentialID: String, clientObservedPRFEnabled: Bool, credentialJSON: Data) {
    self.credentialID = credentialID
    self.clientObservedPRFEnabled = clientObservedPRFEnabled
    self.credentialJSON = credentialJSON
  }
}

public struct PasskeyPRFAssertionResult: Sendable {
  public let credentialID: String
  public let prfInput: Data
  public let localPRFOutput: Data
  public let assertionJSON: Data

  public init(credentialID: String, prfInput: Data, localPRFOutput: Data, assertionJSON: Data) {
    self.credentialID = credentialID
    self.prfInput = prfInput
    self.localPRFOutput = localPRFOutput
    self.assertionJSON = assertionJSON
  }
}

@available(macOS 11.0, iOS 14.0, *)
public protocol PasskeyWalletProvider: Sendable {
  func register(optionsJSON: Data) async throws -> PasskeyRegistrationResult
  func assertPRF(options: WalletPRFOptions) async throws -> PasskeyPRFAssertionResult
}

public struct WalletKeyWrapping: Sendable, Equatable {
  public let credentialID: String
  public let prfInput: String
  public let kdfAlg: String
  public let kdfInfo: String
  public let wrappingAlg: String
  public let wrappingVersion: Int
  public let wrappedDEK: String
  public let wrappedDEKNonce: String
  public let wrappedDEKAad: String

  public init(
    credentialID: String,
    prfInput: String,
    kdfAlg: String,
    kdfInfo: String,
    wrappingAlg: String,
    wrappingVersion: Int,
    wrappedDEK: String,
    wrappedDEKNonce: String,
    wrappedDEKAad: String
  ) {
    self.credentialID = credentialID
    self.prfInput = prfInput
    self.kdfAlg = kdfAlg
    self.kdfInfo = kdfInfo
    self.wrappingAlg = wrappingAlg
    self.wrappingVersion = wrappingVersion
    self.wrappedDEK = wrappedDEK
    self.wrappedDEKNonce = wrappedDEKNonce
    self.wrappedDEKAad = wrappedDEKAad
  }
}

public struct WalletCompleteRequest: Sendable, Equatable {
  public let walletVersion: Int
  public let blobVersion: Int
  public let dekID: String
  public let aeadAlg: String
  public let encryptedWalletBlob: String
  public let encryptedBlobNonce: String
  public let encryptedBlobAad: String
  public let keyWrapping: WalletKeyWrapping

  public init(
    walletVersion: Int,
    blobVersion: Int,
    dekID: String,
    aeadAlg: String,
    encryptedWalletBlob: String,
    encryptedBlobNonce: String,
    encryptedBlobAad: String,
    keyWrapping: WalletKeyWrapping
  ) {
    self.walletVersion = walletVersion
    self.blobVersion = blobVersion
    self.dekID = dekID
    self.aeadAlg = aeadAlg
    self.encryptedWalletBlob = encryptedWalletBlob
    self.encryptedBlobNonce = encryptedBlobNonce
    self.encryptedBlobAad = encryptedBlobAad
    self.keyWrapping = keyWrapping
  }

  public func serverPayloadData() throws -> Data {
    try WalletServerPayloadEncoder.encodeJSONObject([
      "walletVersion": walletVersion,
      "blobVersion": blobVersion,
      "dekId": dekID,
      "aeadAlg": aeadAlg,
      "encryptedWalletBlob": encryptedWalletBlob,
      "encryptedBlobNonce": encryptedBlobNonce,
      "encryptedBlobAad": encryptedBlobAad,
      "keyWrapping": [
        "credentialId": keyWrapping.credentialID,
        "prfInput": keyWrapping.prfInput,
        "kdfAlg": keyWrapping.kdfAlg,
        "kdfInfo": keyWrapping.kdfInfo,
        "wrappingAlg": keyWrapping.wrappingAlg,
        "wrappingVersion": keyWrapping.wrappingVersion,
        "wrappedDEK": keyWrapping.wrappedDEK,
        "wrappedDEKNonce": keyWrapping.wrappedDEKNonce,
        "wrappedDEKAad": keyWrapping.wrappedDEKAad,
      ],
    ])
  }
}

public struct WalletCompleteResponse: Sendable {
  public let walletID: String
  public let created: Bool
  public let walletVersion: Int

  public init(walletID: String, created: Bool, walletVersion: Int) {
    self.walletID = walletID
    self.created = created
    self.walletVersion = walletVersion
  }
}

public struct WalletUnlockResponse: Sendable {
  public let walletID: String
  public let ciphertext: WalletCompleteRequest
  public let keyWrapping: WalletKeyWrapping

  public init(walletID: String, ciphertext: WalletCompleteRequest, keyWrapping: WalletKeyWrapping) {
    self.walletID = walletID
    self.ciphertext = ciphertext
    self.keyWrapping = keyWrapping
  }
}

public struct WalletEncryptedRecord: Sendable, Equatable {
  public let walletID: String
  public let ciphertext: WalletCompleteRequest

  public init(walletID: String, ciphertext: WalletCompleteRequest) {
    self.walletID = walletID
    self.ciphertext = ciphertext
  }

  public var encryptedWalletBlob: String { ciphertext.encryptedWalletBlob }
}

public struct WalletCreateResult: Sendable {
  public let walletID: String
  public let encryptedRecord: WalletEncryptedRecord

  public init(walletID: String, encryptedRecord: WalletEncryptedRecord) {
    self.walletID = walletID
    self.encryptedRecord = encryptedRecord
  }
}

public struct WalletUnlockResult: Sendable {
  public let walletID: String
  public let plaintext: Data

  public init(walletID: String, plaintext: Data) {
    self.walletID = walletID
    self.plaintext = plaintext
  }
}
