import type { ConfigPlaybook } from "./api"

export const OBSERVE_SWITCH_OWN_SAVE =
  "Save your other changes first, then switch this playbook to observe."

export const ONE_OBSERVE_SWITCH = "Switch one playbook to observe per save."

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

export function samePlaybookExceptMode(a: ConfigPlaybook, b: ConfigPlaybook): boolean {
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

/**
 * Whether a save that switches playbooks to observe also changes something else.
 * The controller refuses such a save; saying it before the request keeps the draft.
 */
export function hasOtherChangesForObserveSwitch(
  loaded: ConfigPlaybook[],
  draft: ConfigPlaybook[],
  switching: string[],
): boolean {
  if (loaded.length !== draft.length) return true
  const switched = new Set(switching)

  for (let index = 0; index < loaded.length; index++) {
    const before = withExplicitMode(loaded[index])
    const after = withExplicitMode(draft[index])

    if (before.name !== after.name) return true

    if (switched.has(after.name)) {
      if (after.mode !== "observe" || before.mode === "observe" || !samePlaybookExceptMode(before, after)) return true
    } else if (!samePlaybook(before, after)) {
      return true
    }
  }

  return false
}

/**
 * Whether a save adds, renames or edits an observing entry while also changing
 * the enforced list. Matches the controller's own-save rule so a rename-and-switch
 * draft gets the same local message as an edit-and-switch draft.
 */
export function mixesObserveSave(loaded: ConfigPlaybook[], draft: ConfigPlaybook[]): boolean {
  let unfamiliarObserving = false

  for (const playbook of draft) {
    if (playbook.mode !== "observe") continue

    const known = loaded.some((before) => before.mode === "observe" && samePlaybookExceptMode(before, playbook))

    if (!known) {
      unfamiliarObserving = true
      break
    }
  }

  if (!unfamiliarObserving) return false

  const kept: ConfigPlaybook[] = []

  for (const playbook of draft) {
    if (playbook.mode !== "observe") {
      kept.push(playbook)
      continue
    }

    const before = loaded.find((entry) => entry.name === playbook.name)

    if (before && before.mode !== "observe") kept.push(playbook)
  }

  const running = loaded.filter((playbook) => playbook.mode !== "observe")

  if (kept.length !== running.length) return true

  for (let index = 0; index < running.length; index++) {
    if (!samePlaybookExceptMode(kept[index], running[index])) return true
  }

  return false
}
