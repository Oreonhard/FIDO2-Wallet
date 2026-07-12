package com.raonsecure.prfwallet.recovery

class RecoveryFlowController(
  private val recoveryKeys: RecoveryKeyService = RecoveryKeyService(),
) {
  fun createWrapping(
    walletDek: ByteArray,
    context: RecoveryWrappingContext,
  ): RecoveryWrappingBundle {
    val key = recoveryKeys.generateRecoveryKey()
    val wrapping = recoveryKeys.wrapWalletDek(walletDek, key, context)
    return RecoveryWrappingBundle(key, wrapping)
  }

  fun recoverWalletDek(
    wrapping: RecoveryWrapping,
    key: RecoveryKey,
    context: RecoveryWrappingContext,
  ): ByteArray = recoveryKeys.unwrapWalletDek(wrapping, key, context)
}

data class RecoveryWrappingBundle(
  val key: RecoveryKey,
  val wrapping: RecoveryWrapping,
)
