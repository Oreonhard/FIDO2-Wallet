import { readFile } from "node:fs/promises"
import type { FastifyInstance } from "fastify"

const WELL_KNOWN_JSON = {
  appleAppSiteAssociation: new URL(
    "../public/.well-known/apple-app-site-association",
    import.meta.url,
  ),
  assetlinks: new URL("../public/.well-known/assetlinks.json", import.meta.url),
} as const

export function registerDomainBindingRoutes(app: FastifyInstance): void {
  app.get("/.well-known/apple-app-site-association", async (_request, reply) => {
    const body = await readFile(WELL_KNOWN_JSON.appleAppSiteAssociation, "utf8")
    return reply.code(200).type("application/json").send(body)
  })

  app.get("/.well-known/assetlinks.json", async (_request, reply) => {
    const body = await readFile(WELL_KNOWN_JSON.assetlinks, "utf8")
    return reply.code(200).type("application/json").send(body)
  })
}
