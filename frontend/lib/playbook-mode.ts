import type { ConfigPlaybook } from "./api"

/** A playbook without a mode is enforced; this is also what older controllers send. */
export function playbookMode(playbook: ConfigPlaybook): "enforce" | "observe" {
  return playbook.mode === "observe" ? "observe" : "enforce"
}

export function withExplicitMode(playbook: ConfigPlaybook): ConfigPlaybook {
  if (playbook.mode !== undefined) return playbook

  return { ...playbook, mode: "enforce" }
}

export function withExplicitModes(playbooks: ConfigPlaybook[]): ConfigPlaybook[] {
  return playbooks.map(withExplicitMode)
}

function withoutMode(playbook: ConfigPlaybook): Omit<ConfigPlaybook, "mode"> {
  const { mode: _mode, ...rest } = playbook

  return rest
}

function samePlaybookExceptMode(a: ConfigPlaybook, b: ConfigPlaybook): boolean {
  const left = withoutMode(withExplicitMode(a))
  const right = withoutMode(withExplicitMode(b))

  return JSON.stringify(left, (_key, entry) => entry ?? undefined) === JSON.stringify(right, (_key, entry) => entry ?? undefined)
}

export function samePlaybook(a: ConfigPlaybook, b: ConfigPlaybook): boolean {
  return (a.mode ?? "enforce") === (b.mode ?? "enforce") && samePlaybookExceptMode(a, b)
}

/** Loaded enforced playbooks whose draft counterpart is now observing. */
export function playbooksSwitchingToObserve(loaded: ConfigPlaybook[], draft: ConfigPlaybook[]): string[] {
  const loadedByName = new Map<string, ConfigPlaybook>()

  for (const playbook of loaded) {
    if (!loadedByName.has(playbook.name)) loadedByName.set(playbook.name, playbook)
  }

  const switching: string[] = []

  for (const playbook of draft) {
    const before = loadedByName.get(playbook.name)

    if (before && before.mode !== "observe" && playbook.mode === "observe") switching.push(playbook.name)
  }

  return switching
}
