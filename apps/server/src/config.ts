import { z } from "zod"
import type { DatabaseConnectionConfig } from "./db/database.ts"
import type { ServerMode } from "./server.ts"

const DATABASE_SCHEMA_PATTERN = /^[a-z][a-z0-9_]{0,62}$/u
const ServerEnvironmentSchema = z.object({
  NODE_ENV: z
    .union([z.literal("development"), z.literal("test"), z.literal("production")])
    .default("production"),
  HOST: z.ipv4().default("127.0.0.1"),
  PORT: z.coerce.number().int().min(0).max(65_535).default(3_000),
  DATABASE_URL: z.url().optional(),
  DATABASE_SCHEMA: z.string().regex(DATABASE_SCHEMA_PATTERN).optional(),
})

type BaseServerConfig = {
  readonly host: string
  readonly port: number
}

export type ServerConfig =
  | (BaseServerConfig & {
      readonly mode: "production"
      readonly database: DatabaseConnectionConfig
    })
  | (BaseServerConfig & {
      readonly mode: Exclude<ServerMode, "production">
      readonly database?: DatabaseConnectionConfig
    })

export type ServerConfigurationErrorCode =
  | "server_environment_invalid"
  | "production_database_required"
  | "database_url_required_for_schema"

export class ServerConfigurationError extends Error {
  readonly name = "ServerConfigurationError"
  readonly code: ServerConfigurationErrorCode

  constructor(code: ServerConfigurationErrorCode) {
    super(messageForConfigurationError(code))
    this.code = code
  }
}

export function loadServerConfig(environment: NodeJS.ProcessEnv): ServerConfig {
  const parsed = ServerEnvironmentSchema.safeParse(environment)
  if (!parsed.success) throw new ServerConfigurationError("server_environment_invalid")
  if (parsed.data.DATABASE_URL === undefined && parsed.data.DATABASE_SCHEMA !== undefined) {
    throw new ServerConfigurationError("database_url_required_for_schema")
  }

  const database =
    parsed.data.DATABASE_URL === undefined
      ? undefined
      : {
          connectionString: parsed.data.DATABASE_URL,
          ...(parsed.data.DATABASE_SCHEMA === undefined
            ? {}
            : { schemaName: parsed.data.DATABASE_SCHEMA }),
        }
  const base = { host: parsed.data["HOST"], port: parsed.data.PORT }
  switch (parsed.data.NODE_ENV) {
    case "production":
      if (database === undefined) {
        throw new ServerConfigurationError("production_database_required")
      }
      return { ...base, mode: "production", database }
    case "development":
      return { ...base, mode: "development", ...(database === undefined ? {} : { database }) }
    case "test":
      return { ...base, mode: "test", ...(database === undefined ? {} : { database }) }
    default:
      return assertNever(parsed.data.NODE_ENV)
  }
}

function messageForConfigurationError(code: ServerConfigurationErrorCode): string {
  switch (code) {
    case "server_environment_invalid":
      return "Server environment configuration is invalid"
    case "production_database_required":
      return "Production database configuration is required"
    case "database_url_required_for_schema":
      return "Database URL is required when a database schema is configured"
    default:
      return assertNever(code)
  }
}

function assertNever(_value: never): never {
  throw new TypeError("Unexpected server configuration variant")
}
