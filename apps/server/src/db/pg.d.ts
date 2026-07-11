declare module "pg" {
  import type { PostgresPool, PostgresPoolClient } from "kysely"

  export type PoolConfig = {
    readonly connectionString?: string
    readonly max?: number
    readonly connectionTimeoutMillis?: number
    readonly idleTimeoutMillis?: number
    readonly options?: string
    readonly application_name?: string
  }

  export class Pool implements PostgresPool {
    constructor(config?: PoolConfig | string)
    connect(): Promise<PostgresPoolClient>
    end(): Promise<void>
  }
}
