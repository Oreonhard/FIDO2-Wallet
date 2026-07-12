package com.raonsecure.prfwallet.session

class SensitiveBuffer private constructor(
  private val bytes: ByteArray,
) {
  private val lock = Any()
  private var cleared = false

  val size: Int
    get() = synchronized(lock) { bytes.size }

  val isCleared: Boolean
    get() = synchronized(lock) { cleared }

  val isZeroized: Boolean
    get() = synchronized(lock) { bytes.all { it == 0.toByte() } }

  fun clear() {
    synchronized(lock) {
      bytes.fill(0)
      cleared = true
    }
  }

  override fun toString(): String =
    synchronized(lock) { "SensitiveBuffer(size=${bytes.size}, cleared=$cleared)" }

  companion object {
    fun copyOf(bytes: ByteArray): SensitiveBuffer = SensitiveBuffer(bytes.copyOf())
  }
}
