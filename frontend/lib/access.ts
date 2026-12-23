import type { ApiToken, OperatorInfo } from "@/lib/api"
import { formatRelative } from "@/lib/format"
import type { TokenRow } from "@/lib/tokens"
import type { Tone } from "@/lib/rule-row"

export type Role = OperatorInfo["role"]

/** What each role may do, from the most to the least. */
export const ROLES = [
  { value: "admin", label: "Admin", lead: "Can change everything", sentence: "Rules, playbooks, settings, protected addresses, accounts and tokens." },
  { value: "operator", label: "Operator", lead: "Can add and withdraw rules", sentence: "But no blackholes, no rules that match only the source, and no settings." },
  { value: "viewer", label: "Viewer", lead: "Can only look", sentence: "Sees the rules, attacks and settings, and changes nothing." },
] as const satisfies { value: Role; label: string; lead: string; sentence: string }[]

export const roleOf = (role: Role) => ROLES.find(({ value }) => value === role) ?? ROLES[2]

/** People first who can do more, then by name. */
export function comparePeople(a: OperatorInfo, b: OperatorInfo): number {
  const rank = ({ role }: OperatorInfo) => ROLES.findIndex(({ value }) => value === role)

  return rank(a) - rank(b) || a.username.localeCompare(b.username)
}

const IDLE_MS = 30 * 24 * 60 * 60 * 1000

/** Nothing was recorded for 30 days, and it is not newer than that. */
export const isIdle = (last: string | null, created: string, now: number) => now - Date.parse(last ?? created) > IDLE_MS

/** A token that a request can still use, as far as the list says. */
export const works = ({ state }: TokenRow) => state === "active" || state === "soon"

/** What a token may do, in a few words. */
export function tokenWords({ scope, source, pop }: ApiToken): string {
  const what = scope === "ingest" ? `Reports as ${source}` : scope === "operator" ? "Can add and withdraw rules" : "Can change almost everything"

  return pop ? `${what}, only at ${pop}` : what
}

/** The state in a few words. An old list cannot vouch for a token, so it does not look healthy then. */
export function stateOf(row: TokenRow, now: number, isOld: boolean): { tone: Tone; words: string } {
  const { token, state, warns } = row
  const end = token.expires_at ? formatRelative(token.expires_at, now) : ""

  switch (state) {
    case "revoked":
      return { tone: "muted", words: token.revoked_by ? `Revoked by ${token.revoked_by}` : "Revoked" }
    case "expired-recently-used":
      return { tone: !warns ? "muted" : token.scope === "ingest" ? "bad" : "warn", words: `Expired ${end}` }
    case "expired":
      return { tone: warns ? "warn" : "muted", words: `Expired ${end}` }
    case "soon":
      return { tone: "warn", words: `Expires ${end}` }
    case "active":
      return isOld ? { tone: "muted", words: "Active when last read" } : { tone: "ok", words: end ? `Expires ${end}` : "Active" }
  }
}
