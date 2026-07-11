import { isAbsolute } from "node:path"
import { CliError } from "./phase-scope-errors.mjs"

function isWithin(path, root) {
  return path === root || path.startsWith(`${root}/`)
}

export function assertChangedFile(path, contractRoots, forbiddenRoots, line) {
  if (typeof path !== "string" || path.length === 0)
    throw new CliError(`invalid changed_files entry at line ${line}`)
  if (path.includes("\0") || path.includes("\\") || isAbsolute(path))
    throw new CliError(`escaping changed_files path at line ${line}: ${path}`)
  if (path.split("/").some((part) => part === "" || part === "." || part === "..")) {
    throw new CliError(`escaping changed_files path at line ${line}: ${path}`)
  }
  if (
    path === ".codegraph" ||
    path.startsWith(".codegraph/") ||
    path === ".omo/plans" ||
    path.startsWith(".omo/plans/")
  ) {
    throw new CliError(`out-of-contract changed_files path at line ${line}: ${path}`)
  }
  if ([...forbiddenRoots].some((root) => isWithin(path, root))) {
    throw new CliError(`forbidden changed_files path at line ${line}: ${path}`)
  }
  if (![...contractRoots].some((root) => isWithin(path, root))) {
    throw new CliError(`out-of-contract changed_files path at line ${line}: ${path}`)
  }
}
