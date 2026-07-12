package com.raonsecure.prfwallet.passkey

private const val PRF_SELF_TEST_KDF_LABEL = "wallet-prf-self-test:v1"
private const val PRF_SELF_TEST_HASH_LABEL = "wallet-prf-self-test-hash:v1"

class AndroidWalletLocalCrypto(
  private val prfProvider: PasskeyPrfProvider,
  private val versionStore: SecureWalletVersionStore,
  private val randomSource: WalletRandomSource = SecureRandomWalletRandomSource(),
  private val serverVerifyPayloadBuilder: ServerVerifyPayloadBuilder = ServerVerifyPayloadBuilder(),
) {
  suspend fun runPrfSelfTest(request: PrfSelfTestRequest): PrfSelfTestResult {
    val context = request.assertionContext
    ensurePrfAllowed(context.rpId)
    val localKey =
      prfProvider.deriveLocalKey(
        request =
          PasskeyPrfRequest(
            credentialId = context.credentialId,
            inputBase64Url = context.prfInputBase64Url,
            rpId = context.rpId,
            challengeBase64Url = context.challengeBase64Url,
            userVerification = context.userVerification,
            credentialTransports = context.credentialTransports,
            timeoutMilliseconds = context.timeoutMilliseconds,
          ),
        parameters =
          PrfKeyDerivationParameters(
            salt = walletSha256("$PRF_SELF_TEST_KDF_LABEL${context.rpId}".encodeToByteArray()),
            info = "$PRF_SELF_TEST_KDF_LABEL${context.rpId}${context.credentialId}".encodeToByteArray(),
          ),
      )
    val selfTestHash =
      localKey.authenticate(
        "$PRF_SELF_TEST_HASH_LABEL${context.rpId}${context.credentialId}".encodeToByteArray(),
      )
    val encodedSelfTestHash =
      try {
        walletBase64Encode(selfTestHash)
      } finally {
        selfTestHash.fill(0)
      }
    return PrfSelfTestResult(
      credentialId = context.credentialId,
      serverVerifyPayload =
        serverVerifyPayloadBuilder.build(request.assertionCredentialJson, ServerVerifyCeremony.ASSERTION),
      localKeySelfTestHashBase64Url = encodedSelfTestHash,
    )
  }

  suspend fun createWallet(request: WalletCreateRequest): PersistedWalletBlob {
    ensurePrfAllowed(request.rpId)
    validateRandoms(request.clientRandom, request.serverRandom)
    val walletDek = randomSource.nextBytes(AES_256_KEY_BYTES)
    val blobNonce = randomSource.nextBytes(AES_GCM_NONCE_BYTES)
    val wrapNonce = randomSource.nextBytes(AES_GCM_NONCE_BYTES)
    try {
      requireWalletLength(walletDek, AES_256_KEY_BYTES, WalletLocalCryptoErrorCode.INVALID_WALLET_DEK_LENGTH)
      requireWalletLength(blobNonce, AES_GCM_NONCE_BYTES, WalletLocalCryptoErrorCode.INVALID_NONCE_LENGTH)
      requireWalletLength(wrapNonce, AES_GCM_NONCE_BYTES, WalletLocalCryptoErrorCode.INVALID_NONCE_LENGTH)
      val prfInput = derivePrfInput(request)
      val blobAad = walletBlobAad(request)
      val localKek = deriveLocalKek(request, prfInput)
      val wrapAad = dekWrappingAad(request, prfInput, localKek.infoHash)
      val encryptedBlob =
        walletAesGcmEncrypt(walletDek, blobNonce, blobAad.canonical.encodeToByteArray(), request.walletPlaintext)
      val wrappedDek = localKek.key.encryptAesGcm(wrapNonce, wrapAad.canonical.encodeToByteArray(), walletDek)
      val persisted = persistedWallet(request, encryptedBlob, blobNonce, blobAad, wrappedDek, wrapNonce, wrapAad, prfInput, localKek.info)
      versionStore.recordSeenWalletVersion(request.walletId, request.walletVersion)
      return persisted
    } finally {
      walletDek.fill(0)
      blobNonce.fill(0)
      wrapNonce.fill(0)
    }
  }

  suspend fun unlockWallet(request: WalletUnlockRequest): ByteArray {
    rejectRollback(request.walletId, request.persistedWallet.walletVersion)
    ensurePrfAllowed(request.rpId)
    validateRandoms(request.clientRandom, request.serverRandom)
    val wrapping = request.persistedWallet.keyWrapping
    if (wrapping.credentialId != request.credentialId) {
      throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.CREDENTIAL_WRAPPING_NOT_FOUND)
    }
    if (wrapping.wrappingVersion != request.wrappingVersion) {
      throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.WRAPPING_VERSION_MISMATCH)
    }
    val prfInput = derivePrfInput(request)
    if (wrapping.prfInputBase64Url != walletBase64Encode(prfInput)) {
      throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.CREDENTIAL_PRF_INPUT_MISMATCH)
    }
    val localKek = deriveLocalKek(request, prfInput)
    val walletDek = unwrapWalletDek(request, prfInput, localKek)
    try {
      val blobAad = walletBlobAad(request)
      if (walletBase64Encode(blobAad.hash) != request.persistedWallet.encryptedBlobAadBase64Url) {
        throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.AUTHENTICATION_FAILED)
      }
      val plaintext =
        walletAesGcmDecrypt(
          walletDek,
          walletBase64Decode(request.persistedWallet.encryptedBlobNonceBase64Url),
          blobAad.canonical.encodeToByteArray(),
          walletBase64Decode(request.persistedWallet.encryptedWalletBlobBase64Url),
        )
      versionStore.recordSeenWalletVersion(request.walletId, request.persistedWallet.walletVersion)
      return plaintext
    } finally {
      walletDek.fill(0)
    }
  }

  private fun rejectRollback(walletId: String, walletVersion: Int) {
    val lastSeen = versionStore.lastSeenWalletVersion(walletId)
    if (lastSeen != null && walletVersion < lastSeen) {
      throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.ROLLBACK_DETECTED)
    }
  }

  private suspend fun ensurePrfAllowed(rpId: String) {
    val capability =
      try {
        prfProvider.prfCapability(rpId)
      } catch (_: PasskeyPrfProviderException) {
        throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.PRF_UNAVAILABLE)
      }
    if (capability == PasskeyPrfCapability.UNSUPPORTED) {
      throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.PRF_UNSUPPORTED)
    }
  }

  private suspend fun deriveLocalKek(request: WalletCreateRequest, prfInput: ByteArray): LocalKek =
    deriveLocalKek(
      KekDerivationContext(
        rpId = request.rpId,
        userId = request.userId,
        walletId = request.walletId,
        credentialId = request.credentialId,
        wrappingVersion = request.wrappingVersion,
        challengeBase64Url = request.challengeBase64Url,
        userVerification = request.userVerification,
        credentialTransports = request.credentialTransports,
        timeoutMilliseconds = request.timeoutMilliseconds,
      ),
      prfInput,
    )

  private suspend fun deriveLocalKek(request: WalletUnlockRequest, prfInput: ByteArray): LocalKek =
    deriveLocalKek(
      KekDerivationContext(
        rpId = request.rpId,
        userId = request.userId,
        walletId = request.walletId,
        credentialId = request.credentialId,
        wrappingVersion = request.wrappingVersion,
        challengeBase64Url = request.challengeBase64Url,
        userVerification = request.userVerification,
        credentialTransports = request.credentialTransports,
        timeoutMilliseconds = request.timeoutMilliseconds,
      ),
      prfInput,
    )

  private suspend fun deriveLocalKek(
    context: KekDerivationContext,
    prfInput: ByteArray,
  ): LocalKek {
    val info = "$HKDF_INFO_LABEL${context.rpId}${context.userId}${context.walletId}${context.credentialId}${context.wrappingVersion}"
    val key =
      try {
        prfProvider.deriveLocalKey(
          PasskeyPrfRequest(
            credentialId = context.credentialId,
            inputBase64Url = walletBase64Encode(prfInput),
            rpId = context.rpId,
            challengeBase64Url = context.challengeBase64Url,
            userVerification = context.userVerification,
            credentialTransports = context.credentialTransports,
            timeoutMilliseconds = context.timeoutMilliseconds,
          ),
          PrfKeyDerivationParameters(hkdfSalt(context.rpId, context.userId, context.walletId), info.encodeToByteArray()),
        )
      } catch (error: PasskeyPrfProviderException) {
        val code =
          if (error.code == PasskeyPrfProviderError.PRF_NOT_RETURNED) {
            WalletLocalCryptoErrorCode.PRF_UNSUPPORTED
          } else {
            WalletLocalCryptoErrorCode.PRF_UNAVAILABLE
          }
        throw WalletLocalCryptoException(code)
      }
    return LocalKek(key, info, walletSha256(info.encodeToByteArray()))
  }

  private data class KekDerivationContext(
    val rpId: String,
    val userId: String,
    val walletId: String,
    val credentialId: String,
    val wrappingVersion: Int,
    val challengeBase64Url: String,
    val userVerification: String,
    val credentialTransports: List<String>,
    val timeoutMilliseconds: Long?,
  )

  private fun unwrapWalletDek(
    request: WalletUnlockRequest,
    prfInput: ByteArray,
    localKek: LocalKek,
  ): ByteArray =
    try {
      val aad = dekWrappingAad(request, prfInput, localKek.infoHash)
      localKek.key.decryptAesGcm(
        walletBase64Decode(request.persistedWallet.keyWrapping.wrappedDekNonceBase64Url),
        aad.canonical.encodeToByteArray(),
        walletBase64Decode(request.persistedWallet.keyWrapping.wrappedDekBase64Url),
      )
    } catch (error: WalletLocalCryptoException) {
      throw error
    } catch (_: Exception) {
      throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.AUTHENTICATION_FAILED)
    }
}
