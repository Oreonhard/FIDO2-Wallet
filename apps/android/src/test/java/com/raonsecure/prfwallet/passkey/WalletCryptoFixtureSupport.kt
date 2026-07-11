package com.raonsecure.prfwallet.passkey

import java.security.MessageDigest
import java.util.Base64
import org.json.JSONObject

internal data class WalletCryptoFixture(
  val rpId: String,
  val userId: String,
  val walletId: String,
  val credentialId: String,
  val wrappingVersion: Int,
  val walletVersion: Int,
  val blobVersion: Int,
  val dekId: String,
  val clientRandom: ByteArray,
  val serverRandom: ByteArray,
  val prfOutput: ByteArray,
  val walletDek: ByteArray,
  val walletPlaintext: ByteArray,
  val blobNonce: ByteArray,
  val wrapNonce: ByteArray,
  val expectedPrfInput: String,
  val expectedKdfInfo: String,
  val expectedWalletBlobAadHash: String,
  val expectedEncryptedWalletBlob: String,
  val expectedDekWrappingAadHash: String,
  val expectedWrappedDek: String,
  val expectedKek: ByteArray,
  val prfOutputBase64Url: String,
  val walletDekBase64Url: String,
  val walletPlaintextBase64Url: String,
) {
  companion object {
    fun load(): WalletCryptoFixture {
      val bytes = requireNotNull(javaClass.classLoader?.getResourceAsStream(FIXTURE_NAME)).readBytes()
      check(sha256Hex(bytes) == FIXTURE_SHA256)
      val root = JSONObject(bytes.decodeToString())
      val inputs = root.getJSONObject("inputs")
      val expected = root.getJSONObject("expected")
      return WalletCryptoFixture(
        rpId = inputs.getString("rp_id"),
        userId = inputs.getString("user_id"),
        walletId = inputs.getString("wallet_id"),
        credentialId = inputs.getString("credential_id"),
        wrappingVersion = inputs.getInt("wrapping_version"),
        walletVersion = inputs.getInt("wallet_version"),
        blobVersion = inputs.getInt("blob_version"),
        dekId = inputs.getString("dek_id"),
        clientRandom = decode(inputs.getString("client_random")),
        serverRandom = decode(inputs.getString("server_random")),
        prfOutput = decode(inputs.getString("prf_output")),
        walletDek = decode(inputs.getString("wallet_dek")),
        walletPlaintext = decode(inputs.getString("wallet_plaintext")),
        blobNonce = decode(inputs.getString("blob_nonce")),
        wrapNonce = decode(inputs.getString("wrap_nonce")),
        expectedPrfInput = expected.getString("prf_input"),
        expectedKdfInfo = expected.getString("kdf_info"),
        expectedWalletBlobAadHash = expected.getString("wallet_blob_aad_hash"),
        expectedEncryptedWalletBlob = expected.getString("encrypted_wallet_blob"),
        expectedDekWrappingAadHash = expected.getString("dek_wrapping_aad_hash"),
        expectedWrappedDek = expected.getString("wrapped_dek"),
        expectedKek = decode(expected.getString("kek")),
        prfOutputBase64Url = inputs.getString("prf_output"),
        walletDekBase64Url = inputs.getString("wallet_dek"),
        walletPlaintextBase64Url = inputs.getString("wallet_plaintext"),
      )
    }

    private const val FIXTURE_NAME = "wallet-crypto-v1.json"
    private const val FIXTURE_SHA256 =
      "7384e0a7e68b575917be05c1fb1e6921cb5b7a741eb8b1a2a8461c085649af2b"
  }
}

internal fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value)

internal class DeterministicWalletRandomSource(
  values: List<ByteArray>,
) : WalletRandomSource {
  private val values = ArrayDeque(values.map(ByteArray::copyOf))

  override fun nextBytes(size: Int): ByteArray {
    val value = values.removeFirstOrNull() ?: error("deterministic random source exhausted")
    check(value.size == size) { "expected $size bytes but got ${value.size}" }
    return value
  }
}

private fun sha256Hex(bytes: ByteArray): String =
  MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
