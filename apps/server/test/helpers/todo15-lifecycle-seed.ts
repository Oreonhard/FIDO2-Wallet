import { Buffer } from "node:buffer"
import type { Kysely } from "kysely"
import {
  type CredentialId,
  type DekId,
  type UserId,
  WrappingVersionSchema,
} from "../../../../packages/protocol/src/ids.ts"
import {
  createDekWrappingAad,
  createRecoveryWrappingAad,
  createWalletBlobAad,
  encodeBytesToBase64Url,
  Sha256Base64UrlSchema,
  sha256,
} from "../../../../packages/protocol/src/index.ts"
import { DatabaseIdSchemas } from "../../src/db/ids.ts"
import type { Database } from "../../src/db/schema.ts"
import { WalletKeyWrappingsRepository } from "../../src/repositories/wallet-key-wrappings-repository.ts"
import { WalletRecoveryWrappingsRepository } from "../../src/repositories/wallet-recovery-wrappings-repository.ts"
import { WalletsRepository } from "../../src/repositories/wallets-repository.ts"
import { WebAuthnCredentialsRepository } from "../../src/repositories/webauthn-credentials-repository.ts"
import { expectedPrfInput } from "../../src/wallet-completion/material.ts"
import {
  HASH_32,
  NEW_BLOB,
  NONCE_12,
  OLD_BLOB,
  RP_ID,
  TODO15_CREDENTIAL,
  TODO15_DEK,
  TODO15_NEW_DEK,
  TODO15_OTHER_CREDENTIAL,
  TODO15_OTHER_USER,
  TODO15_USER,
  TODO15_WALLET,
} from "./todo15-lifecycle-fixture.ts"

export async function seedTodo15Wallet(
  database: Kysely<Database>,
  input: { readonly secondCredential: boolean; readonly recovery: boolean },
): Promise<void> {
  await database.deleteFrom("wallet_recovery_wrappings").execute()
  await database.deleteFrom("wallet_key_wrappings").execute()
  await database.deleteFrom("webauthn_credentials").execute()
  await database.deleteFrom("wallets").execute()
  await database.deleteFrom("users").execute()
  await database
    .insertInto("users")
    .values([{ id: TODO15_USER }, { id: TODO15_OTHER_USER }])
    .execute()
  const wallets = new WalletsRepository(database)
  await wallets.create({ id: TODO15_WALLET, userId: TODO15_USER, status: "initializing" })
  await wallets.completeInitial({
    userId: TODO15_USER,
    walletId: TODO15_WALLET,
    expectedWalletVersion: 1,
    status: "active",
    ciphertext: {
      encryptedBlob: OLD_BLOB,
      encryptedBlobNonce: NONCE_12,
      encryptedBlobAadHash: walletAad(TODO15_DEK, 1, 1),
      blobVersion: 1,
      aeadAlg: "AES-GCM-256",
      dekId: TODO15_DEK,
    },
  })
  await seedCredential(database, TODO15_CREDENTIAL, TODO15_USER)
  await seedKeyWrapping(database, TODO15_CREDENTIAL, TODO15_DEK, 1)
  if (input.secondCredential) {
    await seedCredential(database, TODO15_OTHER_CREDENTIAL, TODO15_USER)
    await seedKeyWrapping(database, TODO15_OTHER_CREDENTIAL, TODO15_DEK, 1)
  }
  if (input.recovery) await seedRecoveryWrapping(database, TODO15_DEK, 1)
}

export function rotationRequest() {
  const walletVersion = 2
  return {
    expectedWalletVersion: 1,
    walletVersion,
    blobVersion: 2,
    dekId: TODO15_NEW_DEK,
    aeadAlg: "AES-GCM-256",
    encryptedWalletBlob: NEW_BLOB,
    encryptedBlobNonce: NONCE_12,
    encryptedBlobAad: walletAad(TODO15_NEW_DEK, walletVersion, 2),
    activeKeyWrappings: [keyWrappingPayload(TODO15_OTHER_CREDENTIAL, TODO15_NEW_DEK)],
    activeRecoveryWrappings: [],
  } as const
}

export function recoveryRotationPayload() {
  const walletVersion = 2
  const kdfInfo = "wallet-recovery:v1:todo15"
  const kdfSalt = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const kdfInfoHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo, "utf8")))
  const kdfSaltHash = encodeBytesToBase64Url(sha256(Buffer.from(kdfSalt, "base64url")))
  const recoveryKeyId = DatabaseIdSchemas.recoveryKey.parse("recovery_todo15")
  return {
    recoveryKeyId,
    recoveryMethodType: "random_code",
    walletVersion,
    dekId: TODO15_NEW_DEK,
    kdfAlg: "HKDF-SHA256",
    kdfSalt,
    kdfInfo,
    wrappingAlg: "AES-GCM-256",
    wrappingVersion,
    wrappedDEK: NEW_BLOB,
    wrappedDEKNonce: NONCE_12,
    wrappedDEKAad: encodeBytesToBase64Url(
      createRecoveryWrappingAad({
        purpose: "wallet-recovery-dek-wrap",
        rp_id: RP_ID,
        user_id: TODO15_USER,
        wallet_id: TODO15_WALLET,
        recovery_key_id: recoveryKeyId,
        recovery_method_type: "random_code",
        wallet_version: walletVersion,
        wrapping_version: wrappingVersion,
        wrapping_alg: "AES-GCM-256",
        kdf_alg: "HKDF-SHA256",
        kdf_salt_hash: kdfSaltHash,
        kdf_info_hash: kdfInfoHash,
        dek_id: TODO15_NEW_DEK,
      }).hash,
    ),
  } as const
}

async function seedCredential(
  database: Kysely<Database>,
  credentialId: CredentialId,
  userId: UserId,
): Promise<void> {
  await new WebAuthnCredentialsRepository(database).create({
    id: credentialId,
    userId,
    webAuthnCredentialId: `raw-${credentialId}`,
    publicKeyCose: Uint8Array.from([1, 2, 3]),
    signCount: 0,
    signCountReliability: "unknown",
    transports: ["internal"],
    backupEligible: true,
    backupState: true,
    userVerifiedRequired: true,
    clientObservedPrfEnabled: true,
    prfSelfTestPassed: true,
    rpId: RP_ID,
    originAllowlistVersion: 1,
  })
}

async function seedKeyWrapping(
  database: Kysely<Database>,
  credentialId: CredentialId,
  dekId: DekId,
  walletVersion: number,
): Promise<void> {
  await new WalletKeyWrappingsRepository(database).create({
    id: DatabaseIdSchemas.keyWrapping.parse(`wrapping_${credentialId}_${dekId}`),
    userId: TODO15_USER,
    walletId: TODO15_WALLET,
    walletVersion,
    credentialId,
    dekId,
    ...keyWrappingFields(credentialId, dekId),
  })
}

async function seedRecoveryWrapping(
  database: Kysely<Database>,
  dekId: DekId,
  walletVersion: number,
): Promise<void> {
  await new WalletRecoveryWrappingsRepository(database).create({
    id: DatabaseIdSchemas.recoveryWrapping.parse("recovery_wrapping_todo15_old"),
    userId: TODO15_USER,
    walletId: TODO15_WALLET,
    walletVersion,
    dekId,
    recoveryMethodType: "random_code",
    recoveryKeyId: DatabaseIdSchemas.recoveryKey.parse("recovery_todo15"),
    kdfAlg: "HKDF-SHA256",
    kdfSalt: HASH_32,
    kdfInfo: "wallet-recovery:v1:todo15",
    kdfInfoHash: encodeBytesToBase64Url(sha256(Buffer.from("wallet-recovery:v1:todo15"))),
    wrappingAlg: "AES-GCM-256",
    wrappingVersion: WrappingVersionSchema.parse(1),
    wrappedDek: OLD_BLOB,
    wrappedDekNonce: NONCE_12,
    wrappedDekAadHash: HASH_32,
  })
}

function keyWrappingPayload(credentialId: CredentialId, dekId: DekId) {
  const fields = keyWrappingFields(credentialId, dekId)
  return {
    credentialId,
    prfInput: fields.prfInput,
    kdfAlg: fields.kdfAlg,
    kdfInfo: fields.kdfInfo,
    wrappingAlg: fields.wrappingAlg,
    wrappingVersion: fields.wrappingVersion,
    wrappedDEK: fields.wrappedDEK,
    wrappedDEKNonce: fields.wrappedDEKNonce,
    wrappedDEKAad: fields.wrappedDEKAad,
  }
}

function keyWrappingFields(credentialId: CredentialId, dekId: DekId) {
  const wrappingVersion = WrappingVersionSchema.parse(1)
  const prfInput = expectedPrfInput({
    userId: TODO15_USER,
    walletId: TODO15_WALLET,
    credentialId,
    wrappingVersion,
    rpId: RP_ID,
  })
  const kdfInfo = ["wallet-kek:v1", RP_ID, TODO15_USER, TODO15_WALLET, credentialId, "1"].join("")
  const prfInputHash = Sha256Base64UrlSchema.parse(
    encodeBytesToBase64Url(sha256(Buffer.from(prfInput, "base64url"))),
  )
  const kdfInfoHash = Sha256Base64UrlSchema.parse(
    encodeBytesToBase64Url(sha256(Buffer.from(kdfInfo))),
  )
  const aad = Sha256Base64UrlSchema.parse(
    dekAad(credentialId, dekId, prfInputHash, kdfInfoHash, wrappingVersion),
  )
  return {
    prfInput,
    prfInputHash,
    kdfAlg: "HKDF-SHA256" as const,
    kdfInfo,
    kdfInfoHash,
    wrappingAlg: "AES-GCM-256" as const,
    wrappingVersion,
    wrappedDEK: NEW_BLOB,
    wrappedDek: NEW_BLOB,
    wrappedDEKNonce: NONCE_12,
    wrappedDekNonce: NONCE_12,
    wrappedDEKAad: aad,
    wrappedDekAadHash: aad,
  }
}

function walletAad(dekId: DekId, walletVersion: number, blobVersion: number): string {
  return encodeBytesToBase64Url(
    createWalletBlobAad({
      purpose: "wallet-blob",
      rp_id: RP_ID,
      user_id: TODO15_USER,
      wallet_id: TODO15_WALLET,
      wallet_version: walletVersion,
      blob_version: blobVersion,
      dek_id: dekId,
      aead_alg: "AES-GCM-256",
    }).hash,
  )
}

function dekAad(
  credentialId: CredentialId,
  dekId: DekId,
  prfInputHash: ReturnType<typeof Sha256Base64UrlSchema.parse>,
  kdfInfoHash: ReturnType<typeof Sha256Base64UrlSchema.parse>,
  wrappingVersion: number,
): string {
  return encodeBytesToBase64Url(
    createDekWrappingAad({
      purpose: "wallet-dek-wrap",
      rp_id: RP_ID,
      user_id: TODO15_USER,
      wallet_id: TODO15_WALLET,
      credential_id: credentialId,
      prf_input_hash: prfInputHash,
      wrapping_version: WrappingVersionSchema.parse(wrappingVersion),
      wrapping_alg: "AES-GCM-256",
      kdf_alg: "HKDF-SHA256",
      kdf_info_hash: kdfInfoHash,
      dek_id: dekId,
    }).hash,
  )
}
