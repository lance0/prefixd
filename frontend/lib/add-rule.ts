import { useSyncExternalStore } from "react"

/** `guided` fills the form from a playbook; `rule` starts empty; `blackhole` drops everything. */
export type AddRuleForm = "guided" | "rule" | "blackhole"

let form: AddRuleForm | null = null
const listeners = new Set<() => void>()

/**
 * Opens Add rule on the page a person is on, and closes it with `null`. The
 * shell shows the form and checks the role. A call before the shell is there
 * is kept until it is.
 */
export function openAddRule(next: AddRuleForm | null = "guided") {
  form = next
  listeners.forEach((listener) => listener())
}

function subscribe(listener: () => void) {
  listeners.add(listener)

  return () => { listeners.delete(listener) }
}

const read = () => form

export function useAddRuleForm(): AddRuleForm | null {
  return useSyncExternalStore(subscribe, read, () => null)
}
