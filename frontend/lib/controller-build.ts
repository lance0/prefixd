import type { ControllerBuildIdentity } from "@/lib/api"

export function dirtyLabel(dirty: boolean | null): string {
  if (dirty === true) return "dirty"

  if (dirty === false) return "clean"

  return "dirty state unknown"
}

/** Compact summary for the session strip; older controllers without build data add nothing. */
export function compactControllerBuild(build?: ControllerBuildIdentity): string | null {
  if (!build || build.channel === "unknown") return null

  return `${build.channel}${build.commit ? `@${build.commit}` : ""} ${dirtyLabel(build.dirty)}`
}
