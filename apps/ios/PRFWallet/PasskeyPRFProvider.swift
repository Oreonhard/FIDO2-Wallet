import CryptoKit
import Foundation

public struct PasskeyPRFRequest: Equatable, Sendable {
  public let credentialID: String
  public let input: Data

  public init(credentialID: String, input: Data) {
    self.credentialID = credentialID
    self.input = input
  }
}

public struct PRFKeyDerivationParameters: Sendable {
  public let salt: Data
  public let info: Data
  public let outputByteCount: Int

  public init(salt: Data, info: Data, outputByteCount: Int = 32) {
    self.salt = salt
    self.info = info
    self.outputByteCount = outputByteCount
  }
}

public enum PasskeyPRFProviderError: Error, Equatable, Sendable {
  case invalidDerivationParameters
  case unavailable
}

@available(macOS 11.0, iOS 14.0, *)
public struct LocalDerivedKey: Sendable {
  private let key: SymmetricKey

  init(key: SymmetricKey) {
    self.key = key
  }

  public func authenticate(_ localData: Data) throws -> Data {
    Data(HMAC<SHA256>.authenticationCode(for: localData, using: key))
  }

  func seal(_ plaintext: Data, nonce: Data, authenticatedData: Data) throws -> Data {
    let sealed = try AES.GCM.seal(
      plaintext,
      using: key,
      nonce: AES.GCM.Nonce(data: nonce),
      authenticating: authenticatedData
    )
    guard let combined = sealed.combined else {
      throw WalletCreateUnlockError.cryptoFailed
    }
    return Data(combined.dropFirst(nonce.count))
  }

  func open(_ ciphertextAndTag: Data, nonce: Data, authenticatedData: Data) throws -> Data {
    let sealed = try AES.GCM.SealedBox(
      combined: nonce + ciphertextAndTag
    )
    do {
      return try AES.GCM.open(sealed, using: key, authenticating: authenticatedData)
    } catch {
      throw WalletCreateUnlockError.cryptoFailed
    }
  }
}

@available(macOS 11.0, iOS 14.0, *)
public protocol PasskeyPRFProvider: Sendable {
  func deriveLocalKey(
    for request: PasskeyPRFRequest,
    parameters: PRFKeyDerivationParameters
  ) async throws -> LocalDerivedKey
}

@available(macOS 11.0, iOS 14.0, *)
enum PRFLocalKeyDerivation {
  static func derive(
    prfOutput: Data,
    parameters: PRFKeyDerivationParameters
  ) throws -> LocalDerivedKey {
    guard prfOutput.count == 32,
      !parameters.salt.isEmpty,
      !parameters.info.isEmpty,
      (16...64).contains(parameters.outputByteCount)
    else {
      throw PasskeyPRFProviderError.invalidDerivationParameters
    }

    let key = HKDF<SHA256>.deriveKey(
      inputKeyMaterial: SymmetricKey(data: prfOutput),
      salt: parameters.salt,
      info: parameters.info,
      outputByteCount: parameters.outputByteCount
    )
    return LocalDerivedKey(key: key)
  }
}
