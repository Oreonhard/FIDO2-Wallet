export type ToolchainContract = {
  readonly packageManager: "pnpm@10.14.0"
  readonly pnpmVersion: "10.14.0"
  readonly devPackageManager: {
    readonly name: "pnpm"
    readonly version: "10.14.0"
    readonly onFail: "download"
  }
  readonly runtime: {
    readonly name: "node"
    readonly version: "22.23.1"
    readonly onFail: "download"
  }
  readonly postgresImage: "postgres:16"
}

export const TOOLCHAIN_CONTRACT = {
  packageManager: "pnpm@10.14.0",
  pnpmVersion: "10.14.0",
  devPackageManager: {
    name: "pnpm",
    version: "10.14.0",
    onFail: "download",
  },
  runtime: {
    name: "node",
    version: "22.23.1",
    onFail: "download",
  },
  postgresImage: "postgres:16",
} as const satisfies ToolchainContract
