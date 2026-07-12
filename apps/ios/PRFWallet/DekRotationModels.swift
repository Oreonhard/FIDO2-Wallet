import Foundation

public enum DekRotationError: Error, Equatable, Sendable {
  case noActiveCredentialWrappings
}

public struct WalletRotationIdentity: Sendable, Equatable {
  public let rpID: String
  public let userID: String
  public let walletID: String

  public init(rpID: String, userID: String, walletID: String) {
    self.rpID = rpID
    self.userID = userID
    self.walletID = walletID
  }
}

public enum CredentialRotationInput: Sendable, Equatable {
  case active(credentialID: String, prfInput: Data, localPRFOutput: Data, wrappingVersion: Int)
  case revoked(credentialID: String)
}

public struct RecoveryRotationInput: Sendable, Equatable {
  public let recoveryKeyID: String
  public let key: RecoveryKey
  public let wrappingVersion: Int

  public init(recoveryKeyID: String, key: RecoveryKey, wrappingVersion: Int) {
    self.recoveryKeyID = recoveryKeyID
    self.key = key
    self.wrappingVersion = wrappingVersion
  }
}

public struct DekRotationRequest: Sendable, Equatable {
  public let identity: WalletRotationIdentity
  public let currentWalletVersion: Int
  public let nextBlobVersion: Int
  public let nextDekID: String
  public let plaintext: Data
  public let credentialInputs: [CredentialRotationInput]
  public let activeRecoveries: [RecoveryRotationInput]

  public init(
    identity: WalletRotationIdentity,
    currentWalletVersion: Int,
    nextBlobVersion: Int,
    nextDekID: String,
    plaintext: Data,
    credentialInputs: [CredentialRotationInput],
    activeRecoveries: [RecoveryRotationInput]
  ) {
    self.identity = identity
    self.currentWalletVersion = currentWalletVersion
    self.nextBlobVersion = nextBlobVersion
    self.nextDekID = nextDekID
    self.plaintext = plaintext
    self.credentialInputs = credentialInputs
    self.activeRecoveries = activeRecoveries
  }
}

public struct WalletRotationCompleteRequest: Sendable, Equatable {
  public let expectedWalletVersion: Int
  public let walletVersion: Int
  public let blobVersion: Int
  public let dekID: String
  public let aeadAlg: String
  public let encryptedWalletBlob: String
  public let encryptedBlobNonce: String
  public let encryptedBlobAad: String
  public let activeKeyWrappings: [WalletKeyWrapping]
  public let activeRecoveryWrappings: [RecoveryWrapping]

  public func serverPayloadData() throws -> Data {
    try WalletServerPayloadEncoder.encodeJSONObject([
      "expectedWalletVersion": expectedWalletVersion,
      "walletVersion": walletVersion,
      "blobVersion": blobVersion,
      "dekId": dekID,
      "aeadAlg": aeadAlg,
      "encryptedWalletBlob": encryptedWalletBlob,
      "encryptedBlobNonce": encryptedBlobNonce,
      "encryptedBlobAad": encryptedBlobAad,
      "activeKeyWrappings": activeKeyWrappings.map(keyWrappingPayload),
      "activeRecoveryWrappings": activeRecoveryWrappings.map(recoveryWrappingPayload),
    ])
  }
}

private func keyWrappingPayload(_ wrapping: WalletKeyWrapping) -> [String: Any] {
  [
    "credentialId": wrapping.credentialID, "prfInput": wrapping.prfInput,
    "kdfAlg": wrapping.kdfAlg, "kdfInfo": wrapping.kdfInfo,
    "wrappingAlg": wrapping.wrappingAlg, "wrappingVersion": wrapping.wrappingVersion,
    "wrappedDEK": wrapping.wrappedDEK, "wrappedDEKNonce": wrapping.wrappedDEKNonce,
    "wrappedDEKAad": wrapping.wrappedDEKAad,
  ]
}

private func recoveryWrappingPayload(_ wrapping: RecoveryWrapping) -> [String: Any] {
  [
    "recoveryKeyId": wrapping.recoveryKeyID, "recoveryMethodType": wrapping.recoveryMethodType,
    "walletVersion": wrapping.walletVersion, "dekId": wrapping.dekID,
    "kdfAlg": wrapping.kdfAlg, "kdfSalt": wrapping.kdfSalt, "kdfInfo": wrapping.kdfInfo,
    "wrappingAlg": wrapping.wrappingAlg, "wrappingVersion": wrapping.wrappingVersion,
    "wrappedDEK": wrapping.wrappedDEK, "wrappedDEKNonce": wrapping.wrappedDEKNonce,
    "wrappedDEKAad": wrapping.wrappedDEKAad,
  ]
}
