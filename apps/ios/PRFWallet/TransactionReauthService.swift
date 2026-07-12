import Foundation

public enum TransactionRisk: Equatable, Sendable {
  case normal
  case high
}

public enum TransactionPRFPurpose: Equatable, Sendable {
  case unlockGate
}

public struct TransactionSummary: Equatable, Sendable {
  public let displayText: String

  public init(displayText: String) {
    self.displayText = displayText
  }
}

public struct TransactionAuthorizationRequest: Equatable, Sendable {
  public let risk: TransactionRisk
  public let summary: TransactionSummary

  public init(risk: TransactionRisk, summary: TransactionSummary) {
    self.risk = risk
    self.summary = summary
  }
}

public struct TransactionFreshReauthResult: Equatable, Sendable {
  public let credentialID: String
  public let prfInput: Data
  public let localPRFOutput: Data
  public let userVerified: Bool

  public init(
    credentialID: String,
    prfInput: Data,
    localPRFOutput: Data,
    userVerified: Bool
  ) {
    self.credentialID = credentialID
    self.prfInput = prfInput
    self.localPRFOutput = localPRFOutput
    self.userVerified = userVerified
  }
}

public enum TransactionAuthorizationDecision: Equatable, Sendable {
  case sessionAccepted(plaintextLength: Int, dekLength: Int)
  case freshReauthAccepted(
    credentialID: String,
    plaintextLength: Int,
    dekLength: Int,
    prfInputLength: Int,
    prfOutputLength: Int,
    prfPurpose: TransactionPRFPurpose
  )
}

public enum TransactionReauthError: Error, Equatable, Sendable {
  case sessionExpired
  case sessionUnavailable
  case userCancelled
  case authenticationFailed
  case missingPRFResult
  case invalidSummary
}

public typealias TransactionSummaryDisplay = @Sendable (TransactionSummary) async -> Void
public typealias FreshTransactionReauth = @Sendable (TransactionSummary) async throws
  -> TransactionFreshReauthResult

public struct TransactionReauthService: Sendable {
  private let displaySummary: TransactionSummaryDisplay
  private let freshReauth: FreshTransactionReauth

  public init(
    displaySummary: @escaping TransactionSummaryDisplay,
    freshReauth: @escaping FreshTransactionReauth
  ) {
    self.displaySummary = displaySummary
    self.freshReauth = freshReauth
  }

  public func authorize(
    _ request: TransactionAuthorizationRequest,
    session: WalletUnlockSession
  ) async throws -> TransactionAuthorizationDecision {
    guard !request.summary.displayText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
      throw TransactionReauthError.invalidSummary
    }
    _ = try currentMaterial(in: session)
    await displaySummary(request.summary)
    let material = try currentMaterial(in: session)

    switch request.risk {
    case .normal:
      return .sessionAccepted(
        plaintextLength: material.plaintextLength,
        dekLength: material.dekLength
      )
    case .high:
      return try await authorizeHighRisk(
        summary: request.summary,
        session: session
      )
    }
  }

  private func authorizeHighRisk(
    summary: TransactionSummary,
    session: WalletUnlockSession
  ) async throws -> TransactionAuthorizationDecision {
    do {
      let reauth = try await freshReauth(summary)
      let material = try currentMaterial(in: session)
      guard reauth.userVerified else {
        throw TransactionReauthError.authenticationFailed
      }
      guard !reauth.prfInput.isEmpty, reauth.localPRFOutput.count == 32 else {
        throw TransactionReauthError.missingPRFResult
      }
      return .freshReauthAccepted(
        credentialID: reauth.credentialID,
        plaintextLength: material.plaintextLength,
        dekLength: material.dekLength,
        prfInputLength: reauth.prfInput.count,
        prfOutputLength: reauth.localPRFOutput.count,
        prfPurpose: .unlockGate
      )
    } catch let error as TransactionReauthError {
      session.clear()
      throw error
    } catch {
      session.clear()
      throw TransactionReauthError.authenticationFailed
    }
  }

  private func currentMaterial(
    in session: WalletUnlockSession
  ) throws -> WalletSessionMaterialLengths {
    do {
      return try session.sensitiveMaterialLengths()
    } catch WalletUnlockSessionError.expired {
      throw TransactionReauthError.sessionExpired
    } catch WalletUnlockSessionError.cleared {
      throw TransactionReauthError.sessionUnavailable
    }
  }
}
