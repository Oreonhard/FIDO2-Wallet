import Foundation
import XCTest

@testable import PRFWallet

final class PasskeyPRFProviderTests: XCTestCase {
  func testFakeProviderExposesOnlyLocallyDerivedOperations() async throws {
    let provider = FakePasskeyPRFProvider(fixtureOutput: Data(repeating: 0x2A, count: 32))
    let request = PasskeyPRFRequest(
      credentialID: "credential-fixture", input: Data(repeating: 0x11, count: 32))
    let parameters = PRFKeyDerivationParameters(
      salt: Data(repeating: 0x22, count: 32),
      info: Data("wallet-kek:v1:test".utf8),
      outputByteCount: 32
    )

    let key = try await provider.deriveLocalKey(for: request, parameters: parameters)
    let authentication = try key.authenticate(Data("local-operation".utf8))

    XCTAssertEqual(authentication.count, 32)
  }
}
