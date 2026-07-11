import Foundation

@testable import PRFWallet

struct FakePasskeyPRFProvider: PasskeyPRFProvider {
  private let fixtureOutput: Data

  init(fixtureOutput: Data) {
    self.fixtureOutput = fixtureOutput
  }

  func deriveLocalKey(
    for request: PasskeyPRFRequest,
    parameters: PRFKeyDerivationParameters
  ) async throws -> LocalDerivedKey {
    try PRFLocalKeyDerivation.derive(prfOutput: fixtureOutput, parameters: parameters)
  }
}
