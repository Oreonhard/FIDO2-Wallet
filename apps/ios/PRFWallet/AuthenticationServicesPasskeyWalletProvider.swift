import AuthenticationServices
import CryptoKit
import Foundation

@available(iOS 18.0, macOS 15.0, *)
@MainActor
public final class AuthenticationServicesPasskeyWalletProvider: NSObject,
  PasskeyWalletProvider, ASAuthorizationControllerDelegate,
  ASAuthorizationControllerPresentationContextProviding
{
  private let relyingPartyIdentifier: String
  private let platformProvider: ASAuthorizationPlatformPublicKeyCredentialProvider
  private let presentationAnchorProvider: @MainActor @Sendable () -> ASPresentationAnchor
  private var activeController: ASAuthorizationController?
  private var authorizationContinuation: CheckedContinuation<ASAuthorization, Error>?

  public init(
    relyingPartyIdentifier: String,
    presentationAnchorProvider: @escaping @MainActor @Sendable () -> ASPresentationAnchor = {
      ASPresentationAnchor()
    }
  ) {
    self.relyingPartyIdentifier = relyingPartyIdentifier
    self.platformProvider = ASAuthorizationPlatformPublicKeyCredentialProvider(
      relyingPartyIdentifier: relyingPartyIdentifier)
    self.presentationAnchorProvider = presentationAnchorProvider
  }

  func makeRegistrationRequest(optionsJSON: Data) throws
    -> ASAuthorizationPlatformPublicKeyCredentialRegistrationRequest
  {
    let options = try RegistrationOptions(json: optionsJSON)
    let request = platformProvider.createCredentialRegistrationRequest(
      challenge: options.challenge,
      name: options.userName,
      userID: options.userID
    )
    request.prf = .checkForSupport
    return request
  }

  func makeAssertionRequest(options: WalletPRFOptions) throws
    -> ASAuthorizationPlatformPublicKeyCredentialAssertionRequest
  {
    let challenge = try WalletBase64URL.decode(options.challenge)
    let request = platformProvider.createCredentialAssertionRequest(challenge: challenge)
    let credentialIDs = try options.allowCredentialIDs.map(WalletBase64URL.decode)
    request.allowedCredentials = credentialIDs.map {
      ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
    }
    request.userVerificationPreference = try Self.userVerificationPreference(
      options.userVerification)
    request.prf = .perCredentialInputValues(
      try prfInputValues(options: options, credentialIDs: credentialIDs))
    return request
  }

  public func register(optionsJSON: Data) async throws -> PasskeyRegistrationResult {
    let request = try makeRegistrationRequest(optionsJSON: optionsJSON)
    let authorization = try await performAuthorization(request: request)
    guard
      let registration =
        authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration
    else {
      throw PasskeyPRFProviderError.unavailable
    }
    let credentialID = WalletBase64URL.encode(registration.credentialID)
    return PasskeyRegistrationResult(
      credentialID: credentialID,
      clientObservedPRFEnabled: registration.prf != nil,
      credentialJSON: try credentialJSON([
        "id": credentialID,
        "rawId": credentialID,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": [
          "clientDataJSON": WalletBase64URL.encode(registration.rawClientDataJSON),
          "attestationObject": WalletBase64URL.encode(registration.rawAttestationObject ?? Data()),
        ],
        "clientExtensionResults": ["prf": ["enabled": registration.prf != nil]],
      ])
    )
  }

  public func assertPRF(options: WalletPRFOptions) async throws -> PasskeyPRFAssertionResult {
    let request = try makeAssertionRequest(options: options)
    let authorization = try await performAuthorization(request: request)
    guard
      let assertion =
        authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion
    else {
      throw PasskeyPRFProviderError.unavailable
    }
    guard let prf = assertion.prf else {
      throw WalletCreateUnlockError.missingPRFResult
    }
    let credentialID = WalletBase64URL.encode(assertion.credentialID)
    guard let prfInput = options.prfInputsByCredential[credentialID] else {
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
    return PasskeyPRFAssertionResult(
      credentialID: credentialID,
      prfInput: try WalletBase64URL.decode(prfInput),
      localPRFOutput: prf.first.dataRepresentation,
      assertionJSON: try credentialJSON([
        "id": credentialID,
        "rawId": credentialID,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": [
          "clientDataJSON": WalletBase64URL.encode(assertion.rawClientDataJSON),
          "authenticatorData": WalletBase64URL.encode(assertion.rawAuthenticatorData),
          "signature": WalletBase64URL.encode(assertion.signature),
          "userHandle": WalletBase64URL.encode(assertion.userID),
        ],
        "clientExtensionResults": ["prf": ["enabled": true]],
      ])
    )
  }

  public func authorizationController(
    controller: ASAuthorizationController,
    didCompleteWithAuthorization authorization: ASAuthorization
  ) {
    finishAuthorization(.success(authorization))
  }

  public func authorizationController(
    controller: ASAuthorizationController,
    didCompleteWithError error: Error
  ) {
    finishAuthorization(.failure(error))
  }

  public func presentationAnchor(
    for controller: ASAuthorizationController
  ) -> ASPresentationAnchor {
    presentationAnchorProvider()
  }

  private func performAuthorization(request: ASAuthorizationRequest) async throws
    -> ASAuthorization
  {
    guard authorizationContinuation == nil else {
      throw PasskeyPRFProviderError.unavailable
    }
    return try await withCheckedThrowingContinuation { continuation in
      authorizationContinuation = continuation
      let controller = ASAuthorizationController(authorizationRequests: [request])
      controller.delegate = self
      controller.presentationContextProvider = self
      activeController = controller
      controller.performRequests()
    }
  }

  private func finishAuthorization(_ result: Result<ASAuthorization, Error>) {
    let continuation = authorizationContinuation
    authorizationContinuation = nil
    activeController = nil
    switch result {
    case .success(let authorization):
      continuation?.resume(returning: authorization)
    case .failure(let error):
      continuation?.resume(throwing: error)
    }
  }

  private func prfInputValues(
    options: WalletPRFOptions,
    credentialIDs: [Data]
  ) throws -> [Data: ASAuthorizationPublicKeyCredentialPRFAssertionInput.InputValues] {
    var values: [Data: ASAuthorizationPublicKeyCredentialPRFAssertionInput.InputValues] = [:]
    for credentialID in credentialIDs {
      let encodedCredentialID = WalletBase64URL.encode(credentialID)
      guard let encodedPRFInput = options.prfInputsByCredential[encodedCredentialID] else {
        throw WalletCreateUnlockError.credentialMappingMismatch
      }
      values[credentialID] = .saltInput1(try WalletBase64URL.decode(encodedPRFInput))
    }
    return values
  }

  private static func userVerificationPreference(
    _ value: String
  ) throws -> ASAuthorizationPublicKeyCredentialUserVerificationPreference {
    switch value {
    case "required":
      return .required
    case "preferred":
      return .preferred
    case "discouraged":
      return .discouraged
    default:
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
  }

  private func credentialJSON(_ fields: [String: Any]) throws -> Data {
    try WalletServerPayloadEncoder.encodeJSONObject(fields)
  }
}

@available(iOS 18.0, macOS 15.0, *)
private struct RegistrationOptions {
  let challenge: Data
  let userID: Data
  let userName: String

  init(json: Data) throws {
    guard
      let root = try JSONSerialization.jsonObject(with: json) as? [String: Any],
      let challenge = root["challenge"] as? String,
      let user = root["user"] as? [String: Any],
      let userID = user["id"] as? String,
      let userName = user["name"] as? String
    else {
      throw WalletCreateUnlockError.credentialMappingMismatch
    }
    self.challenge = try WalletBase64URL.decode(challenge)
    self.userID = try WalletBase64URL.decode(userID)
    self.userName = userName
  }
}

@available(iOS 18.0, macOS 15.0, *)
extension SymmetricKey {
  fileprivate var dataRepresentation: Data {
    withUnsafeBytes { Data($0) }
  }
}
