import { describe, expect, it } from "vitest"
import { InMemoryAuthSessionProvider } from "../src/auth/auth-session-provider.ts"
import { createServer } from "../src/server.ts"
import { FakeClock } from "./helpers/fake-clock.ts"

const NOW_MS = 1_735_689_600_000

function createTestServer() {
  return createServer({
    mode: "test",
    sessionProvider: new InMemoryAuthSessionProvider(),
    clock: new FakeClock(NOW_MS),
  })
}

describe("domain binding well-known routes", () => {
  it("Given the Apple association artifact When requested over HTTP Then it returns the production app identifier as JSON", async () => {
    // Given
    const app = createTestServer()

    try {
      // When
      const response = await app.inject({
        method: "GET",
        url: "/.well-known/apple-app-site-association",
      })

      // Then
      expect(response.statusCode).toBe(200)
      expect(response.headers["content-type"]).toContain("application/json")
      expect(response.json()).toMatchObject({
        webcredentials: { apps: ["9TKT2BJHQF.com.raonsecure.prfwallet"] },
      })
    } finally {
      await app.close()
    }
  })

  it("Given the Android assetlinks artifact When requested over HTTP Then it returns credential delegation as JSON", async () => {
    // Given
    const app = createTestServer()

    try {
      // When
      const response = await app.inject({
        method: "GET",
        url: "/.well-known/assetlinks.json",
      })

      // Then
      expect(response.statusCode).toBe(200)
      expect(response.headers["content-type"]).toContain("application/json")
      expect(response.json()).toEqual([
        expect.objectContaining({
          relation: expect.arrayContaining(["delegate_permission/common.get_login_creds"]),
          target: expect.objectContaining({
            namespace: "android_app",
            package_name: "com.raonsecure.prfwallet",
          }),
        }),
      ])
    } finally {
      await app.close()
    }
  })

  it("Given an unknown well-known path When requested over HTTP Then the generic 404 remains unchanged", async () => {
    // Given
    const app = createTestServer()

    try {
      // When
      const response = await app.inject({
        method: "GET",
        url: "/.well-known/unknown-domain-binding.json",
      })

      // Then
      expect(response.statusCode).toBe(404)
      expect(response.json()).toEqual({
        error: { code: "not_found", message: "Resource was not found" },
      })
    } finally {
      await app.close()
    }
  })
})
