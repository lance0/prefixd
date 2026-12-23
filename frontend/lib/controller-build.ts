import type { ControllerBuildIdentity } from "@/lib/api"

function nothingKnown(build: ControllerBuildIdentity): boolean {
  return build.channel === "unknown" && build.commit === null && build.dirty === null
}

/** Same format as `prefixdctl status`, for example `main faa8f701847f clean`. */
export function formatControllerBuild(build?: ControllerBuildIdentity): string {
  if (!build || nothingKnown(build)) return "unknown"

  const dirty = build.dirty === true ? "dirty" : build.dirty === false ? "clean" : "dirty unknown"

  return `${build.channel} ${build.commit ?? "unknown"} ${dirty}`
}
