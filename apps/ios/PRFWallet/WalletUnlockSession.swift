import Foundation

public protocol WalletSessionClock: Sendable {
  func now() -> Date
}

public struct SystemWalletSessionClock: WalletSessionClock {
  public init() {}

  public func now() -> Date {
    Date()
  }
}

public enum WalletUnlockSessionError: Error, Equatable, Sendable {
  case expired
  case cleared
}

public struct WalletSessionMaterialLengths: Equatable, Sendable {
  public let plaintextLength: Int
  public let dekLength: Int
}

public final class WalletUnlockSession: @unchecked Sendable {
  // Sendable invariant: session state is lock-protected; material mutation is delegated to locked buffers.
  private enum State {
    case active
    case expired
    case cleared
  }

  private let lock = NSLock()
  private let clock: WalletSessionClock
  private let expiresAt: Date
  private var state: State = .active
  private let plaintext: SensitiveBuffer
  private let walletDEK: SensitiveBuffer

  public init(
    plaintext: Data,
    walletDEK: Data,
    ttl: TimeInterval,
    clock: WalletSessionClock = SystemWalletSessionClock()
  ) {
    self.plaintext = SensitiveBuffer(plaintext)
    self.walletDEK = SensitiveBuffer(walletDEK)
    self.clock = clock
    expiresAt = clock.now().addingTimeInterval(ttl)
  }

  deinit {
    clear()
  }

  public var plaintextIsZeroized: Bool {
    plaintext.isZeroized
  }

  public var dekIsZeroized: Bool {
    walletDEK.isZeroized
  }

  public func sensitiveMaterialLengths() throws -> WalletSessionMaterialLengths {
    lock.lock()
    let resolvedState = stateAfterExpiryCheckLocked(now: clock.now())
    let plaintextLength = plaintext.length
    let dekLength = walletDEK.length
    lock.unlock()

    switch resolvedState {
    case .active:
      return WalletSessionMaterialLengths(
        plaintextLength: plaintextLength,
        dekLength: dekLength
      )
    case .expired:
      throw WalletUnlockSessionError.expired
    case .cleared:
      throw WalletUnlockSessionError.cleared
    }
  }

  public func handleDidEnterBackground() {
    clear()
  }

  public func clear() {
    lock.lock()
    clearLocked(state: .cleared)
    lock.unlock()
  }

  private func stateAfterExpiryCheckLocked(now: Date) -> State {
    guard state == .active else {
      return state
    }
    guard now < expiresAt else {
      clearLocked(state: .expired)
      return .expired
    }
    return .active
  }

  private func clearLocked(state nextState: State) {
    plaintext.zeroize()
    walletDEK.zeroize()
    state = nextState
  }
}
