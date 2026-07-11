import type { z } from "zod"
import {
  PairingDekTransferAvailableEventSchema,
  PairingJoinedEventSchema,
} from "./pairing-schemas.ts"

export type ProtocolServerEventId = "pairingJoined" | "pairingDekTransferAvailable"
export type ProtocolServerEventDiscriminant = "pairing.joined" | "pairing.dek-transfer.available"

export type ProtocolServerEventContract = {
  readonly event: ProtocolServerEventDiscriminant
  readonly schema: z.ZodType
}

export const PROTOCOL_SERVER_EVENT_REGISTRY = {
  pairingJoined: {
    event: "pairing.joined",
    schema: PairingJoinedEventSchema,
  },
  pairingDekTransferAvailable: {
    event: "pairing.dek-transfer.available",
    schema: PairingDekTransferAvailableEventSchema,
  },
} satisfies Record<ProtocolServerEventId, ProtocolServerEventContract>

export type ProtocolServerEvent =
  | z.infer<typeof PairingJoinedEventSchema>
  | z.infer<typeof PairingDekTransferAvailableEventSchema>
