package com.raonsecure.prfwallet.passkey

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

private const val VERSION_STORE_PREFS = "prf_wallet_versions_v1"
private const val VERSION_STORE_ALIAS = "prf_wallet_last_seen_version_v1"
private const val VERSION_AAD_PREFIX = "last_seen_wallet_version:v1:"
private const val AES_GCM = "AES/GCM/NoPadding"
private const val AES_GCM_TAG_BITS = 128
private const val ANDROID_KEYSTORE = "AndroidKeyStore"

interface WalletVersionRecordStorage {
  fun read(walletId: String): String?

  fun write(walletId: String, record: String)
}

interface WalletVersionRecordProtector {
  fun protect(walletId: String, walletVersion: Int): String

  fun unprotect(walletId: String, record: String): Int
}

class AuthenticatedWalletVersionStore(
  private val storage: WalletVersionRecordStorage,
  private val protector: WalletVersionRecordProtector,
) : SecureWalletVersionStore {
  override fun lastSeenWalletVersion(walletId: String): Int? =
    storage.read(walletId)?.let { protector.unprotect(walletId, it) }

  override fun recordSeenWalletVersion(walletId: String, walletVersion: Int) {
    val current = lastSeenWalletVersion(walletId)
    if (current != null && walletVersion < current) {
      throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.ROLLBACK_DETECTED)
    }
    storage.write(walletId, protector.protect(walletId, walletVersion))
  }
}

class SharedPreferencesWalletVersionRecordStorage(
  context: Context,
  preferencesName: String = VERSION_STORE_PREFS,
) : WalletVersionRecordStorage {
  private val preferences: SharedPreferences =
    context.applicationContext.getSharedPreferences(preferencesName, Context.MODE_PRIVATE)

  override fun read(walletId: String): String? = preferences.getString(walletId, null)

  override fun write(walletId: String, record: String) {
    check(preferences.edit().putString(walletId, record).commit())
  }
}

class AndroidKeyStoreVersionRecordProtector(
  private val keyAlias: String = VERSION_STORE_ALIAS,
) : WalletVersionRecordProtector {
  override fun protect(walletId: String, walletVersion: Int): String =
    AesGcmVersionRecordProtector(loadOrCreateKey()).protect(walletId, walletVersion)

  override fun unprotect(walletId: String, record: String): Int =
    AesGcmVersionRecordProtector(loadOrCreateKey()).unprotect(walletId, record)

  private fun loadOrCreateKey(): SecretKey {
    val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).also { it.load(null) }
    (keyStore.getKey(keyAlias, null) as? SecretKey)?.let { return it }
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
    generator.init(
      KeyGenParameterSpec.Builder(
        keyAlias,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
      )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(AES_256_KEY_BYTES * 8)
        .build(),
    )
    return generator.generateKey()
  }
}

class AesGcmVersionRecordProtector(
  private val secretKey: SecretKey,
  private val randomSource: WalletRandomSource = SecureRandomWalletRandomSource(),
) : WalletVersionRecordProtector {
  constructor(keyBytes: ByteArray) : this(SecretKeySpec(keyBytes.copyOf(), "AES"))

  override fun protect(walletId: String, walletVersion: Int): String {
    val nonce = randomSource.nextBytes(AES_GCM_NONCE_BYTES)
    val ciphertext =
      cipher(Cipher.ENCRYPT_MODE, nonce, walletId).doFinal(walletVersion.toString().encodeToByteArray())
    return JSONObject()
      .put("nonce", walletBase64Encode(nonce))
      .put("ciphertext", walletBase64Encode(ciphertext))
      .toString()
  }

  override fun unprotect(walletId: String, record: String): Int =
    try {
      val json = JSONObject(record)
      val nonce = walletBase64Decode(json.getString("nonce"))
      val ciphertext = walletBase64Decode(json.getString("ciphertext"))
      cipher(Cipher.DECRYPT_MODE, nonce, walletId).doFinal(ciphertext).decodeToString().toInt()
    } catch (_: Exception) {
      throw WalletLocalCryptoException(WalletLocalCryptoErrorCode.AUTHENTICATION_FAILED)
    }

  private fun cipher(
    mode: Int,
    nonce: ByteArray,
    walletId: String,
  ): Cipher =
    Cipher.getInstance(AES_GCM).also {
      it.init(mode, secretKey, GCMParameterSpec(AES_GCM_TAG_BITS, nonce))
      it.updateAAD("$VERSION_AAD_PREFIX$walletId".encodeToByteArray())
    }
}

class InMemoryWalletVersionRecordStorage : WalletVersionRecordStorage {
  private val records = mutableMapOf<String, String>()

  override fun read(walletId: String): String? = records[walletId]

  override fun write(walletId: String, record: String) {
    records[walletId] = record
  }
}

fun androidSecureWalletVersionStore(context: Context): SecureWalletVersionStore =
  AuthenticatedWalletVersionStore(
    SharedPreferencesWalletVersionRecordStorage(context),
    AndroidKeyStoreVersionRecordProtector(),
  )
