import type { FastifyInstance } from "fastify"

export type ServerListenOptions = {
  readonly host: string
  readonly port: number
}

export type ServerLifecycle = {
  readonly close: () => Promise<void>
  readonly listen: (options: ServerListenOptions) => Promise<string>
}

export function createServerLifecycle(app: FastifyInstance): ServerLifecycle {
  let closePromise: Promise<void> | undefined
  const close = (): Promise<void> => {
    closePromise ??= app.close()
    return closePromise
  }

  return {
    close,
    listen: async (options) => {
      try {
        return await app.listen(options)
      } catch (error) {
        const [closeResult] = await Promise.allSettled([close()])
        if (closeResult?.status === "rejected") {
          app.log.error("Server cleanup failed after listen error")
        }
        throw error
      }
    },
  }
}
