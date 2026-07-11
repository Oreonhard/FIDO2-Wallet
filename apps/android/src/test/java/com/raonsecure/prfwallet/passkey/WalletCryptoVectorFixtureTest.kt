package com.raonsecure.prfwallet.passkey

import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WalletCryptoVectorFixtureTest {
  @Test
  fun walletCryptoV1FixtureOutputsThroughLocalDerivation() = runTest {
    val bytes = requireNotNull(javaClass.classLoader?.getResourceAsStream(FIXTURE_NAME)).readBytes()
    assertEquals(FIXTURE_SHA256, sha256Hex(bytes))

    val root = JSONObject(bytes.decodeToString())
    val semantics = root.getJSONObject("semantics")
    val inputs = root.getJSONObject("inputs")
    val expected = root.getJSONObject("expected")
    assertEquals(1, root.getInt("fixture_version"))
    assertEquals("base64url-no-pad", semantics.getString("binary_encoding"))
    assertEquals(16, semantics.getInt("aes_gcm_tag_bytes"))
    assertEquals(12, semantics.getInt("nonce_bytes"))

    val prfOutput = decode(inputs, "prf_output")
    val salt = decode(expected, "hkdf_salt")
    val expectedKey = decode(expected, "kek")
    val wrappedDek = decode(expected, "wrapped_dek")
    assertEquals(32, prfOutput.size)
    assertEquals(32, salt.size)
    assertEquals(32, expectedKey.size)
    assertEquals(48, wrappedDek.size)
    assertEquals(12, decode(inputs, "blob_nonce").size)
    assertEquals(12, decode(inputs, "wrap_nonce").size)
    assertTrue(decode(expected, "encrypted_wallet_blob").size > 16)

    val provider = FakePasskeyPrfProvider(prfOutput)
    val request = PasskeyPrfRequest(inputs.getString("credential_id"), expected.getString("prf_input"))
    val key =
      provider.deriveLocalKey(
        request,
        PrfKeyDerivationParameters(
          salt = salt,
          info = expected.getString("kdf_info").encodeToByteArray(),
        ),
      )
    val proof = "wallet-crypto-v1-local-proof".encodeToByteArray()
    val expectedAuthentication =
      Mac.getInstance(HMAC_SHA256).run {
        init(SecretKeySpec(expectedKey, HMAC_SHA256))
        doFinal(proof)
      }
    assertArrayEquals(expectedAuthentication, key.authenticate(proof))
    println("CRYPTO_VECTOR_OBSERVABLE Android sha256=7384e0a7 wrappedDekBytes=${wrappedDek.size}")
  }

  private fun decode(source: JSONObject, key: String): ByteArray =
    Base64.getUrlDecoder().decode(source.getString(key))

  private fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

  private companion object {
    const val FIXTURE_NAME = "wallet-crypto-v1.json"
    const val FIXTURE_SHA256 = "7384e0a7e68b575917be05c1fb1e6921cb5b7a741eb8b1a2a8461c085649af2b"
    const val HMAC_SHA256 = "HmacSHA256"
  }
}
