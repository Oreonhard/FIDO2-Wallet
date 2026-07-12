import type { Kysely } from "kysely"
import type { CredentialId, DekId, UserId } from "../../../../packages/protocol/src/ids.ts"
import { DatabaseIdSchemas } from "../../src/db/ids.ts"
import type { Database } from "../../src/db/schema.ts"
import { WalletKeyWrappingsRepository } from "../../src/repositories/wallet-key-wrappings-repository.ts"
import { WalletsRepository } from "../../src/repositories/wallets-repository.ts"
import { WebAuthnCredentialsRepository } from "../../src/repositories/webauthn-credentials-repository.ts"
import { keyWrappingFields, keyWrappingPayload, walletAad } from "./todo15-lifecycle-aad.ts"
import {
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
import { recoveryRotationPayload, seedRecoveryWrapping } from "./todo15-lifecycle-recovery.ts"

export { recoveryRotationPayload }

type KeyWrappingSeed = {
  readonly database: Kysely<Database>
  readonly credentialId: CredentialId
  readonly dekId: DekId
  readonly walletVersion: number
}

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
  await seedKeyWrapping({
    database,
    credentialId: TODO15_CREDENTIAL,
    dekId: TODO15_DEK,
    walletVersion: 1,
  })
  if (input.secondCredential) {
    await seedCredential(database, TODO15_OTHER_CREDENTIAL, TODO15_USER)
    await seedKeyWrapping({
      database,
      credentialId: TODO15_OTHER_CREDENTIAL,
      dekId: TODO15_DEK,
      walletVersion: 1,
    })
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

async function seedKeyWrapping(input: KeyWrappingSeed): Promise<void> {
  await new WalletKeyWrappingsRepository(input.database).create({
    id: DatabaseIdSchemas.keyWrapping.parse(`wrapping_${input.credentialId}_${input.dekId}`),
    userId: TODO15_USER,
    walletId: TODO15_WALLET,
    walletVersion: input.walletVersion,
    credentialId: input.credentialId,
    dekId: input.dekId,
    ...keyWrappingFields(input.credentialId, input.dekId),
  })
}
