package com.raonsecure.prfwallet.passkey

enum class ServerVerifyCeremony {
  REGISTRATION,
  ASSERTION,
}

enum class ServerVerifyPayloadErrorCode {
  INVALID_JSON,
  INVALID_FIELD,
  FORBIDDEN_LOCAL_SECRET,
  REQUEST_TOO_COMPLEX,
}

class ServerVerifyPayloadException(
  val code: ServerVerifyPayloadErrorCode,
  val path: String,
) : IllegalArgumentException("${code.name}: $path")

internal fun invalidServerField(path: String): Nothing =
  throw ServerVerifyPayloadException(ServerVerifyPayloadErrorCode.INVALID_FIELD, path)
