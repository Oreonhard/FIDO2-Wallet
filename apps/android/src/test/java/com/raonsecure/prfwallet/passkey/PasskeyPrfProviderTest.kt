package com.raonsecure.prfwallet.passkey

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class PasskeyPrfProviderTest {
  @Test
  fun fakeProviderExposesOnlyLocallyDerivedOperations() = runTest {
    val provider = FakePasskeyPrfProvider(ByteArray(32) { 0x2A })
    val request = PasskeyPrfRequest("credential-fixture", "ERERERERERERERERERERERERERERERERERERERERERE")
    val parameters =
      PrfKeyDerivationParameters(
        salt = ByteArray(32) { 0x22 },
        info = "wallet-kek:v1:test".encodeToByteArray(),
        outputByteCount = 32,
      )

    val key = provider.deriveLocalKey(request, parameters)
    val authentication = key.authenticate("local-operation".encodeToByteArray())

    assertEquals(32, authentication.size)
  }

  @Test
  fun productionBytecodeHasNoRawPrfDerivationHelper() {
    assertThrows(ClassNotFoundException::class.java) {
      Class.forName("com.raonsecure.prfwallet.passkey.PrfLocalKeyDerivation")
    }

    val hasRawByteConstructor =
      LocalDerivedKey::class.java.declaredConstructors.any { constructor ->
        constructor.parameterTypes.any { parameter -> parameter == ByteArray::class.java }
      }
    assertFalse(hasRawByteConstructor)
  }
}
