import Foundation

@testable import PRFWallet

enum WalletUnlockTamper: Sendable, CaseIterable {
  case encryptedWalletBlob
  case encryptedBlobAad
  case wrappedDEK
  case wrappedDEKAad
  case prfInputInvalidBase64

  func apply(to request: WalletCompleteRequest) -> WalletCompleteRequest {
    switch self {
    case .encryptedWalletBlob:
      return request.copy(encryptedWalletBlob: flipBase64URL(request.encryptedWalletBlob))
    case .encryptedBlobAad:
      return request.copy(encryptedBlobAad: flipBase64URL(request.encryptedBlobAad))
    case .wrappedDEK:
      return request.copy(
        keyWrapping: request.keyWrapping.copy(
          wrappedDEK: flipBase64URL(request.keyWrapping.wrappedDEK)
        )
      )
    case .wrappedDEKAad:
      return request.copy(
        keyWrapping: request.keyWrapping.copy(
          wrappedDEKAad: flipBase64URL(request.keyWrapping.wrappedDEKAad)
        )
      )
    case .prfInputInvalidBase64:
      return request.copy(
        keyWrapping: request.keyWrapping.copy(prfInput: "*")
      )
    }
  }

  private func flipBase64URL(_ value: String) -> String {
    let replacement: Character = value.last == "A" ? "B" : "A"
    return String(value.dropLast()) + String(replacement)
  }
}

extension WalletCompleteRequest {
  func copy(
    walletVersion: Int? = nil,
    encryptedWalletBlob: String? = nil,
    encryptedBlobAad: String? = nil,
    keyWrapping: WalletKeyWrapping? = nil
  ) -> WalletCompleteRequest {
    WalletCompleteRequest(
      walletVersion: walletVersion ?? self.walletVersion,
      blobVersion: blobVersion,
      dekID: dekID,
      aeadAlg: aeadAlg,
      encryptedWalletBlob: encryptedWalletBlob ?? self.encryptedWalletBlob,
      encryptedBlobNonce: encryptedBlobNonce,
      encryptedBlobAad: encryptedBlobAad ?? self.encryptedBlobAad,
      keyWrapping: keyWrapping ?? self.keyWrapping
    )
  }
}

extension WalletKeyWrapping {
  func copy(
    prfInput: String? = nil,
    wrappedDEK: String? = nil,
    wrappedDEKAad: String? = nil
  ) -> WalletKeyWrapping {
    WalletKeyWrapping(
      credentialID: credentialID,
      prfInput: prfInput ?? self.prfInput,
      kdfAlg: kdfAlg,
      kdfInfo: kdfInfo,
      wrappingAlg: wrappingAlg,
      wrappingVersion: wrappingVersion,
      wrappedDEK: wrappedDEK ?? self.wrappedDEK,
      wrappedDEKNonce: wrappedDEKNonce,
      wrappedDEKAad: wrappedDEKAad ?? self.wrappedDEKAad
    )
  }
}
