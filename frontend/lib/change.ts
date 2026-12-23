import type { AuditEntry } from "./api"
import { actionWords } from "./rule-row"

// The entries of the audit log in the words of the list and the details.

const ACTIONS = new Map([
  ["create", "Rule added"], ["extend", "Rule extended"], ["withdraw", "Rule withdrawn"], ["expire", "Rule expired"],
  ["announce", "Rule sent to the speaker"], ["escalate", "Rule made stricter"], ["reject", "Report refused"], ["reject_rule", "Rule refused"],
  ["ingest", "Report received"], ["unban_deferred", "Withdrawal held back"], ["unban_deferral_cleared", "Held-back withdrawal canceled"],
  ["safelist_add", "Address protected"], ["safelist_remove", "Address no longer protected"],
  ["pause_automation", "Automation paused"], ["resume_automation", "Automation resumed"],
  ["change_playbook_mode", "Playbook mode changed"], ["update_playbooks", "Playbooks changed"],
  ["update_correlation", "Correlation changed"], ["update_alerting", "Alerts changed"],
  ["operator.create", "Account added"], ["operator.delete", "Account deleted"], ["operator.password_change", "Password changed"],
  ["sso_account.create", "Directory account added"], ["sso_account.restore", "Directory account restored"], ["sso_account.delete", "Directory account deleted"],
  ["api_token.create", "API token added"], ["api_token.revoke", "API token revoked"],
  ["adopt_speaker_target", "Speaker adopted"], ["tag_origin_mode", "Older rules marked"],
])

/** The action in words. One without its own is shown by its name. */
export function actionName(action: string): string {
  const known = ACTIONS.get(action)

  if (known) return known
  const words = action.replaceAll(/[_.]/g, " ")

  return words.charAt(0).toUpperCase() + words.slice(1)
}

function ruleAction(value: string): string {
  return value === "police" || value === "discard" || value === "mark" || value === "blackhole"
    ? actionWords({ action_type: value, rate_bps: null })
    : value
}

function isCleanup({ action, details }: AuditEntry): boolean {
  return action === "withdraw" && details.operation_id === null &&
    typeof details.prefix === "string" && typeof details.next_hop === "string" && typeof details.owner === "string"
}

export function changeName(entry: AuditEntry): string {
  if (isCleanup(entry)) return "Leftover route removed"
  const { from_action: from, to_action: to } = entry.details

  return entry.action === "escalate" && typeof from === "string" && typeof to === "string"
    ? `Escalated from ${ruleAction(from).toLowerCase()} to ${ruleAction(to).toLowerCase()}`
    : actionName(entry.action)
}

export function cleanupNote(entry: AuditEntry): string | null {
  return isCleanup(entry) ? `prefixd removed its own route for ${entry.details.prefix} via ${entry.details.next_hop}. No one requested a withdrawal.` : null
}

const REFUSALS = new Set(["reject", "reject_rule"])

export const isRefusal = ({ action }: Pick<AuditEntry, "action">) => REFUSALS.has(action)

/** What the change is about, in a few words: the address when there is one, else the name of the target. */
export function subjectOf({ victim_ip: address, details, target_id: target, target_type: type }: AuditEntry): { text: string; isAddress: boolean } | null {
  const about = address ?? details.victim_ip

  if (about) return { text: about, isAddress: true }

  const name = [details.username, details.name, details.playbook].find((value) => typeof value === "string" && value !== "")

  if (typeof name === "string") return { text: name, isAddress: false }

  // The target of a protected address is its prefix.
  return target === null || target === undefined ? null : { text: target, isAddress: type === "safelist" || type === "prefix" }
}

export const reasonOf = ({ details }: Pick<AuditEntry, "details">): string | null => (typeof details.reason === "string" && details.reason !== "" ? details.reason : null)

export const CHANGE_CSV = ["timestamp", "actor_type", "actor_id", "action", "target_type", "target_id", "victim_ip", "reason"]

export const changeCsvRow = (entry: AuditEntry): string[] => [
  entry.timestamp, entry.actor_type, entry.actor_id ?? "", entry.action, entry.target_type ?? "", entry.target_id ?? "", entry.victim_ip ?? "", reasonOf(entry) ?? "",
]
