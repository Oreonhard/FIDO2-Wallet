import { spawnSync } from "node:child_process"
import { mkdirSync, readdirSync, realpathSync, symlinkSync, writeFileSync } from "node:fs"
import { isAbsolute, join, relative } from "node:path"
import { fileURLToPath } from "node:url"
import { z } from "zod"

export const PACKAGE_ROOT = fileURLToPath(new URL("..", import.meta.url))
const WORKSPACE_ROOT = join(PACKAGE_ROOT, "..", "..")
const PACKAGE_PATH = "packages/protocol"
export const PINNED_PNPM_VERSION = "10.14.0"

const PackReportSchema = z.object({
  name: z.literal("@prf-wallet/protocol"),
  version: z.string(),
  filename: z.string().endsWith(".tgz"),
  files: z.array(z.object({ path: z.string().min(1) })).min(1),
})

class PackageArtifactCommandError extends Error {
  readonly name = "PackageArtifactCommandError"

  constructor(input: {
    readonly command: string
    readonly status: number | null
    readonly stdout: string
    readonly stderr: string
  }) {
    const detail = input.stderr.trim() || input.stdout.trim()
    super(
      `${input.command} exited ${input.status ?? "without status"}${detail ? `: ${detail}` : ""}`,
    )
  }
}

export function runCommand(command: string, args: readonly string[], cwd: string): string {
  const result = spawnSync(command, args, { cwd, encoding: "utf8" })
  if (result.status !== 0) {
    throw new PackageArtifactCommandError({
      command,
      status: result.status,
      stdout: result.stdout,
      stderr: result.stderr,
    })
  }
  return result.stdout
}

export function runPinnedPnpm(args: readonly string[]): string {
  return runCommand("corepack", [`pnpm@${PINNED_PNPM_VERSION}`, ...args], WORKSPACE_ROOT)
}

function packReport(tempRoot: string) {
  return PackReportSchema.parse(
    JSON.parse(
      runPinnedPnpm(["-C", PACKAGE_PATH, "pack", "--pack-destination", tempRoot, "--json"]),
    ),
  )
}

export function packAndExtract(tempRoot: string) {
  const report = packReport(tempRoot)
  const extractionRoot = join(tempRoot, "extracted")
  mkdirSync(extractionRoot)
  const tarballPath = isAbsolute(report.filename)
    ? report.filename
    : join(tempRoot, report.filename)
  runCommand("tar", ["-xzf", tarballPath, "-C", extractionRoot], PACKAGE_ROOT)
  return { report, packageRoot: join(extractionRoot, "package"), tarballPath }
}

export function collectFiles(root: string): readonly string[] {
  const files: string[] = []
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const path = join(root, entry.name)
    if (entry.isDirectory()) files.push(...collectFiles(path))
    if (entry.isFile()) files.push(path)
  }
  return files
}

export function createConsumerProject(tempRoot: string, packedRoot: string): string {
  const projectRoot = join(tempRoot, "consumer")
  const modulesRoot = join(packedRoot, "node_modules")
  mkdirSync(modulesRoot)
  for (const dependency of ["canonicalize", "zod"] as const) {
    symlinkSync(
      realpathSync(join(PACKAGE_ROOT, "node_modules", dependency)),
      join(modulesRoot, dependency),
      "dir",
    )
  }
  mkdirSync(join(modulesRoot, "@types"))
  symlinkSync(
    realpathSync(join(PACKAGE_ROOT, "node_modules", "@types", "node")),
    join(modulesRoot, "@types", "node"),
    "dir",
  )
  const entryPath = join(packedRoot, "src", "index.ts")
  const relativeEntry = relative(projectRoot, entryPath).replaceAll("\\", "/")
  const importSpecifier = relativeEntry.startsWith(".") ? relativeEntry : `./${relativeEntry}`
  mkdirSync(projectRoot)
  writeFileSync(join(projectRoot, "package.json"), JSON.stringify({ type: "module" }))
  writeFileSync(
    join(projectRoot, "consumer.ts"),
    [
      `import { type WalletCryptoErrorCode, sha256 } from "${importSpecifier}"`,
      'const code: WalletCryptoErrorCode = "authentication_failed"',
      "const digest: Uint8Array = sha256(new Uint8Array())",
      "void code",
      "void digest",
      "",
    ].join("\n"),
  )
  writeFileSync(
    join(projectRoot, "tsconfig.json"),
    JSON.stringify({
      compilerOptions: {
        target: "ES2024",
        module: "NodeNext",
        moduleResolution: "NodeNext",
        strict: true,
        noUncheckedIndexedAccess: true,
        exactOptionalPropertyTypes: true,
        verbatimModuleSyntax: true,
        allowImportingTsExtensions: true,
        noEmit: true,
        skipLibCheck: true,
        typeRoots: [join(modulesRoot, "@types")],
        types: ["node"],
      },
      include: ["consumer.ts"],
    }),
  )
  return projectRoot
}
