package com.raonsecure.prfwallet.passkey

private const val WALLET_BLOB_AAD_PURPOSE = "wallet-blob"
private const val DEK_WRAP_AAD_PURPOSE = "wallet-dek-wrap"

internal data class AadMaterial(
  val canonical: String,
  val hash: ByteArray,
)

internal fun walletBlobAad(request: WalletCreateRequest): AadMaterial =
  walletBlobAad(
    rpId = request.rpId,
    userId = request.userId,
    walletId = request.walletId,
    walletVersion = request.walletVersion,
    blobVersion = request.blobVersion,
    dekId = request.dekId,
  )

internal fun walletBlobAad(request: WalletUnlockRequest): AadMaterial =
  walletBlobAad(
    rpId = request.rpId,
    userId = request.userId,
    walletId = request.walletId,
    walletVersion = request.persistedWallet.walletVersion,
    blobVersion = request.persistedWallet.blobVersion,
    dekId = request.persistedWallet.dekId,
  )

internal fun dekWrappingAad(
  request: WalletCreateRequest,
  prfInput: ByteArray,
  kdfInfoHash: ByteArray,
): AadMaterial =
  dekWrappingAad(
    rpId = request.rpId,
    userId = request.userId,
    walletId = request.walletId,
    credentialId = request.credentialId,
    dekId = request.dekId,
    wrappingVersion = request.wrappingVersion,
    prfInput = prfInput,
    kdfInfoHash = kdfInfoHash,
  )

internal fun dekWrappingAad(
  request: WalletUnlockRequest,
  prfInput: ByteArray,
  kdfInfoHash: ByteArray,
): AadMaterial =
  dekWrappingAad(
    rpId = request.rpId,
    userId = request.userId,
    walletId = request.walletId,
    credentialId = request.credentialId,
    dekId = request.persistedWallet.dekId,
    wrappingVersion = request.wrappingVersion,
    prfInput = prfInput,
    kdfInfoHash = kdfInfoHash,
  )

internal fun persistedWallet(
  request: WalletCreateRequest,
  encryptedBlob: ByteArray,
  blobNonce: ByteArray,
  blobAad: AadMaterial,
  wrappedDek: ByteArray,
  wrapNonce: ByteArray,
  wrapAad: AadMaterial,
  prfInput: ByteArray,
  kdfInfo: String,
): PersistedWalletBlob =
  PersistedWalletBlob(
    walletId = request.walletId,
    walletVersion = request.walletVersion,
    blobVersion = request.blobVersion,
    dekId = request.dekId,
    aeadAlg = AES_GCM_256,
    encryptedWalletBlobBase64Url = walletBase64Encode(encryptedBlob),
    encryptedBlobNonceBase64Url = walletBase64Encode(blobNonce),
    encryptedBlobAadBase64Url = walletBase64Encode(blobAad.hash),
    keyWrapping =
      PersistedCredentialDekWrapping(
        credentialId = request.credentialId,
        prfInputBase64Url = walletBase64Encode(prfInput),
        kdfAlg = HKDF_SHA256,
        kdfInfo = kdfInfo,
        wrappingAlg = AES_GCM_256,
        wrappingVersion = request.wrappingVersion,
        wrappedDekBase64Url = walletBase64Encode(wrappedDek),
        wrappedDekNonceBase64Url = walletBase64Encode(wrapNonce),
        wrappedDekAadBase64Url = walletBase64Encode(wrapAad.hash),
      ),
  )

private fun walletBlobAad(
  rpId: String,
  userId: String,
  walletId: String,
  walletVersion: Int,
  blobVersion: Int,
  dekId: String,
): AadMaterial {
  val canonical =
    "{\"aead_alg\":\"$AES_GCM_256\",\"blob_version\":$blobVersion,\"dek_id\":\"${escape(dekId)}\"," +
      "\"purpose\":\"$WALLET_BLOB_AAD_PURPOSE\",\"rp_id\":\"${escape(rpId)}\",\"user_id\":\"${escape(userId)}\"," +
      "\"wallet_id\":\"${escape(walletId)}\",\"wallet_version\":$walletVersion}"
  return AadMaterial(canonical, walletSha256(canonical.encodeToByteArray()))
}

private fun dekWrappingAad(
  rpId: String,
  userId: String,
  walletId: String,
  credentialId: String,
  dekId: String,
  wrappingVersion: Int,
  prfInput: ByteArray,
  kdfInfoHash: ByteArray,
): AadMaterial {
  val canonical =
    "{\"credential_id\":\"${escape(credentialId)}\",\"dek_id\":\"${escape(dekId)}\"," +
      "\"kdf_alg\":\"$HKDF_SHA256\",\"kdf_info_hash\":\"${walletBase64Encode(kdfInfoHash)}\"," +
      "\"prf_input_hash\":\"${walletBase64Encode(walletSha256(prfInput))}\",\"purpose\":\"$DEK_WRAP_AAD_PURPOSE\"," +
      "\"rp_id\":\"${escape(rpId)}\",\"user_id\":\"${escape(userId)}\",\"wallet_id\":\"${escape(walletId)}\"," +
      "\"wrapping_alg\":\"$AES_GCM_256\",\"wrapping_version\":$wrappingVersion}"
  return AadMaterial(canonical, walletSha256(canonical.encodeToByteArray()))
}

private fun escape(value: String): String = value.replace("\\", "\\\\").replace("\"", "\\\"")
