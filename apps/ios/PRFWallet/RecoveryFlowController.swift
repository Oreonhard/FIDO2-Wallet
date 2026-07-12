import Foundation

@available(macOS 11.0, iOS 14.0, *)
public struct RecoveryFlowController: Sendable {
  private let recoveryKeys: RecoveryKeyService

  public init(recoveryKeys: RecoveryKeyService = RecoveryKeyService()) {
    self.recoveryKeys = recoveryKeys
  }

  public func createWrapping(
    walletDEK: Data,
    context: RecoveryWrappingContext
  ) throws -> (key: RecoveryKey, wrapping: RecoveryWrapping) {
    let key = try recoveryKeys.generateRecoveryKey()
    let wrapping = try recoveryKeys.wrap(walletDEK: walletDEK, key: key, context: context)
    return (key, wrapping)
  }

  public func recoverWalletDEK(
    wrapping: RecoveryWrapping,
    key: RecoveryKey,
    context: RecoveryWrappingContext
  ) throws -> Data {
    try recoveryKeys.unwrap(wrapping: wrapping, key: key, context: context)
  }
}
