import { Buffer } from "node:buffer"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, relative } from "node:path"
import { pathToFileURL } from "node:url"
import { describe, expect, it } from "vitest"
import { z } from "zod"
import rawFixture from "../fixtures/wallet-crypto-v1.json" with { type: "json" }
import { WalletCryptoVectorFixtureSchema } from "../src/index.ts"
import {
  collectFiles,
  createConsumerProject,
  PACKAGE_ROOT,
  PINNED_PNPM_VERSION,
  packAndExtract,
  runCommand,
  runPinnedPnpm,
} from "./package-artifact-helpers.ts"

const PackedPackageMetadataSchema = z.object({
  types: z.literal("./src/index.ts"),
  exports: z.object({
    ".": z.object({
      types: z.literal("./src/index.ts"),
      import: z.literal("./src/index.ts"),
    }),
  }),
})
const fixture = WalletCryptoVectorFixtureSchema.parse(rawFixture)
const FORBIDDEN_PACKAGE_PREFIXES = ["fixtures/", "scripts/", "test/"] as const
const REQUIRED_PACKAGE_PATHS = [
  "package.json",
  "README.md",
  "src/index.ts",
  "src/crypto-vector-fixture.ts",
  "src/crypto-vectors.ts",
] as const
const FIXTURE_ONLY_VALUES = [
  fixture.inputs.client_random,
  fixture.inputs.server_random,
  fixture.inputs.prf_output,
  fixture.inputs.wallet_dek,
  fixture.inputs.wallet_plaintext,
  fixture.inputs.blob_nonce,
  fixture.inputs.wrap_nonce,
  fixture.expected.prf_input,
  fixture.expected.hkdf_salt,
  fixture.expected.kek,
  fixture.expected.encrypted_wallet_blob,
  fixture.expected.wrapped_dek,
] as const

describe("package-artifact", () => {
  it("Given the declared package manager When the child version is queried Then pnpm 10.14.0 is used", () => {
    expect(runPinnedPnpm(["--version"]).trim()).toBe(PINNED_PNPM_VERSION)
  })

  it("Given a pnpm 10 protocol tarball When its report members and bytes are parsed Then only runtime material is present", () => {
    const tempRoot = mkdtempSync(join(tmpdir(), "prf-wallet-protocol-pack-"))
    try {
      const artifact = packAndExtract(tempRoot)
      const packedFiles = collectFiles(artifact.packageRoot)
      const reportPaths = artifact.report.files.map((file) => file.path)
      const memberPaths = runCommand("tar", ["-tzf", artifact.tarballPath], PACKAGE_ROOT)
        .trim()
        .split("\n")
        .filter((path) => path.startsWith("package/") && !path.endsWith("/"))
        .map((path) => path.slice("package/".length))
      const extractedPaths = packedFiles.map((path) => relative(artifact.packageRoot, path))
      const leaks = packedFiles.flatMap((path) => {
        const bytes = readFileSync(path)
        return FIXTURE_ONLY_VALUES.filter((value) => bytes.includes(Buffer.from(value))).map(() =>
          relative(artifact.packageRoot, path),
        )
      })

      for (const requiredPath of REQUIRED_PACKAGE_PATHS) {
        expect(reportPaths).toContain(requiredPath)
      }
      expect(
        reportPaths.filter((path) =>
          FORBIDDEN_PACKAGE_PREFIXES.some((prefix) => path.startsWith(prefix)),
        ),
      ).toEqual([])
      expect(memberPaths.toSorted()).toEqual(reportPaths.toSorted())
      expect(extractedPaths.toSorted()).toEqual(reportPaths.toSorted())
      expect(leaks).toEqual([])
    } finally {
      rmSync(tempRoot, { recursive: true, force: true })
    }
  })

  it("Given the packed source package When public export targets are driven Then runtime and types resolve", () => {
    const tempRoot = mkdtempSync(join(tmpdir(), "prf-wallet-protocol-consumer-"))
    try {
      const artifact = packAndExtract(tempRoot)
      const projectRoot = createConsumerProject(tempRoot, artifact.packageRoot)
      const metadata = PackedPackageMetadataSchema.parse(
        JSON.parse(readFileSync(join(artifact.packageRoot, "package.json"), "utf8")),
      )
      const runtimeEntry = pathToFileURL(
        join(artifact.packageRoot, metadata.exports["."].import),
      ).href
      const runtimeOutput = runCommand(
        process.execPath,
        [
          "--experimental-strip-types",
          "--input-type=module",
          "--eval",
          [
            `import { WalletCryptoVectorFixtureSchema, sha256 } from ${JSON.stringify(runtimeEntry)}`,
            'if (typeof WalletCryptoVectorFixtureSchema.parse !== "function") throw new Error("schema_missing")',
            'if (sha256(new Uint8Array()).byteLength !== 32) throw new Error("hash_unusable")',
            'console.log("PACKED_PUBLIC_IMPORT=PASS")',
          ].join(";"),
        ],
        projectRoot,
      )
      const typecheckOutput = runPinnedPnpm([
        "exec",
        "tsc",
        "--noEmit",
        "-p",
        join(projectRoot, "tsconfig.json"),
      ])

      expect(runtimeOutput.trim()).toBe("PACKED_PUBLIC_IMPORT=PASS")
      expect(typecheckOutput).toBe("")
    } finally {
      rmSync(tempRoot, { recursive: true, force: true })
    }
  })
})
