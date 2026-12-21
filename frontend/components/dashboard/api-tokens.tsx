"use client"

import { useId, useRef, useState, type FormEvent } from "react"
import { Copy, Plus, RefreshCw, Ban } from "lucide-react"
import { toast } from "sonner"
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { EmptyState, ErrorState, LoadingRows } from "@/components/dashboard/states"
import { StatusPill, Tag } from "@/components/dashboard/status-pill"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useApiTokens, useCorrelationConfig } from "@/hooks/use-api"
import { ApiError, apiErrorMessage, createApiToken, isText, revokeApiToken, rotateApiToken, type ApiToken, type TokenScope } from "@/lib/api"
import { copyText } from "@/lib/clipboard"
import { MISSING, formatRelative } from "@/lib/format"

const NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,57}$/
const SOURCE_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/
const BUILT_IN_SOURCES = ["fastnetmon", "fastnetmon-hostgroup", "alertmanager"]
const EXPIRY_DAYS = ["never", "30", "90", "365"] as const

// Not a valid username (`^[A-Za-z0-9_-]{1,64}$`), so it never collides with a creator.
const ANY_CREATOR = "*"

// Per-viewer convenience: only the controller URL is stored, never anything about a token.
const API_BASE_KEY = "prefixd-token-snippet-api"

function initialApiBase(): string {
  if (typeof window === "undefined") return ""

  try {
    return window.localStorage.getItem(API_BASE_KEY) || window.location.origin
  } catch {
    return window.location.origin
  }
}

/** Expiry warnings look this far ahead and this far back. A last use this recent is "recently used". */
const EXPIRY_WINDOW_MS = 14 * 24 * 60 * 60 * 1000

type TokenState = "active" | "soon" | "expired-recently-used" | "expired" | "revoked"

interface TokenExpiry {
  state: TokenState
  /** Needs an operator's attention. */
  warns: boolean
}

/**
 * A token's state at `now`, and whether it needs attention. An expired token stops warning
 * once its expiry is more than 14 days old, whatever its last recorded use.
 */
export function tokenExpiry(token: Pick<ApiToken, "expires_at" | "last_used_at" | "revoked_at">, now: number): TokenExpiry {
  if (token.revoked_at) return { state: "revoked", warns: false }

  if (!token.expires_at) return { state: "active", warns: false }
  const remaining = Date.parse(token.expires_at) - now

  if (remaining > EXPIRY_WINDOW_MS) return { state: "active", warns: false }

  if (remaining > 0) return { state: "soon", warns: true }
  const recentlyUsed = token.last_used_at !== null && now - Date.parse(token.last_used_at) <= EXPIRY_WINDOW_MS

  return { state: recentlyUsed ? "expired-recently-used" : "expired", warns: -remaining <= EXPIRY_WINDOW_MS }
}

interface TokenRow extends TokenExpiry {
  token: ApiToken
}

/** An expired ingest token that was in use: its detector may be locked out. */
function isUrgent({ token, state }: TokenRow): boolean {
  return state === "expired-recently-used" && token.scope === "ingest"
}

const STATE_ORDER: Record<TokenState, number> = { soon: 1, active: 2, "expired-recently-used": 3, expired: 3, revoked: 4 }

function compareRows(a: TokenRow, b: TokenRow): number {
  const rank = (row: TokenRow) => isUrgent(row) ? 0 : STATE_ORDER[row.state]
  const byRank = rank(a) - rank(b)

  if (byRank !== 0) return byRank
  const byExpiry = a.state === "soon" ? Date.parse(a.token.expires_at ?? "") - Date.parse(b.token.expires_at ?? "") : 0

  return byExpiry || a.token.name.localeCompare(b.token.name)
}

/** A stale list cannot vouch for a token, so "Active" loses its healthy color and says so. */
function TokenStatePill({ row: { token, state }, stale }: { row: TokenRow; stale: boolean }) {
  switch (state) {
    case "revoked":
      return <StatusPill tone="neutral">Revoked{token.revoked_by ? ` by ${token.revoked_by}` : ""}</StatusPill>
    case "expired-recently-used":
      return <StatusPill tone="danger">Expired · recently used</StatusPill>
    case "expired":
      return <StatusPill tone="warning">Expired</StatusPill>
    case "soon":
      return <StatusPill tone="warning">Expires within 14 days</StatusPill>
    case "active":
      return stale ? <StatusPill tone="neutral">Active when last read</StatusPill> : <StatusPill tone="success">Active</StatusPill>
  }
}

function countTokens(count: number, verb: [one: string, many: string]): string {
  return count === 1 ? `1 token ${verb[0]}` : `${count} tokens ${verb[1]}`
}

export interface TokenSnippet {
  title: string
  text: string
}

/** The account each known client runs as; it alone may read the token file. */
function clientUser(token: Pick<ApiToken, "scope" | "source">): string {
  if (token.scope === "ingest" && (token.source === "fastnetmon" || token.source === "fastnetmon-hostgroup")) return "fastnetmon"

  if (token.scope === "ingest" && token.source === "alertmanager") return "alertmanager"

  return "<the client's account>"
}

/**
 * Ready-to-paste setup for a new token's client (ADR 034 §13). Every snippet reads the token
 * from a file only the client's account can read, so the secret itself never appears here: it
 * is shown once, in its own field.
 */
export function tokenSnippets(token: Pick<ApiToken, "name" | "scope" | "source">, origin: string, bearerAdapters: string[] = []): TokenSnippet[] {
  const file = `/etc/prefixd/${token.name}.token`
  // The file is the client's alone, so a test from a login shell reads it through sudo.
  const header = `printf 'header = "Authorization: Bearer %s"\\n' "$(sudo cat ${file})" |`
  const user = clientUser(token)

  const fileSetup = [
    "# Paste the token, press Enter, then Ctrl-D. Only CLIENT_USER can read the file.",
    "# An existing file is never overwritten. If an earlier try left it empty, remove it first.",
    `CLIENT_USER="${user}"`,
    "sudo install -d -m 0755 /etc/prefixd",
    `sudo sh -c 'set -C; umask 077; cat > ${file}'`,
    `sudo chown "$CLIENT_USER" ${file}`,
    `sudo chmod 0400 ${file}`,
  ]

  if (token.scope === "ingest" && token.source === "alertmanager") {
    fileSetup.splice(1, 0,
      "# CLIENT_USER is the account Alertmanager runs as: prometheus on Debian and Ubuntu packages.",
      "# In a container, mount the file read-only and owned by the container's user (nobody in the",
      "# official image); never make it world-readable.")
  }

  const snippets: TokenSnippet[] = [{ title: "Token file", text: fileSetup.join("\n") }]

  if (token.scope !== "ingest") {
    snippets.push({
      title: "prefixdctl",
      text: [
        "# As CLIENT_USER, which owns the token file:",
        `export PREFIXD_API=${origin}`,
        `export PREFIXD_TOKEN_FILE=${file}`,
        "prefixdctl status",
      ].join("\n"),
    }, {
      title: "Test with curl",
      text: [
        "# The header goes to curl on stdin (-K -), never on the command line.",
        header,
        `  curl -K - --fail-with-body ${origin}/v1/health/detail`,
      ].join("\n"),
    })

    return snippets
  }

  if (token.source === "fastnetmon") {
    snippets.push({
      title: "FastNetMon notify script (/etc/default/prefixd)",
      text: [`PREFIXD_API="${origin}"`, `PREFIXD_TOKEN_FILE="${file}"`].join("\n"),
    })
  } else if (token.source === "fastnetmon-hostgroup") {
    snippets.push({
      title: "Hostgroup shim, one event per attacked network",
      text: [
        "# As fastnetmon. Each network needs its own event ID.",
        `printf 'header = "Authorization: Bearer %s"\\n' "$(cat ${file})" |`,
        `  curl -K - -X POST "${origin}/v1/events" -H "Content-Type: application/json" \\`,
        `    -d '{"event_id": "<unique id>", "timestamp": "<RFC 3339 time>", "source": "fastnetmon-hostgroup", "victim_ip": "<network CIDR>", "vector": "udp_flood", "confidence": 0.9}'`,
      ].join("\n"),
    })
  } else if (token.source === "alertmanager") {
    snippets.push({
      title: "Alertmanager receiver",
      text: [
        "receivers:",
        "  - name: prefixd",
        "    webhook_configs:",
        `      - url: "${origin}/v1/signals/alertmanager"`,
        "        send_resolved: true",
        "        http_config:",
        "          authorization:",
        "            type: Bearer",
        `            credentials_file: ${file}`,
      ].join("\n"),
    })
  } else if (token.source && bearerAdapters.includes(token.source)) {
    snippets.push({
      title: "Webhook or Grafana contact point",
      text: [
        `URL:            ${origin}/v1/signals/webhook/${token.source}`,
        "Authorization:  Bearer <the token>",
        "# Grafana: authorization_scheme Bearer, authorization_credentials <the token>",
      ].join("\n"),
    })
  }

  snippets.push({
    title: "Test with curl",
    text: [
      "# The header goes to curl on stdin (-K -), never on the command line. An empty event is",
      "# refused after authentication: 400 or 422 means the token works, 401 or 403 means it does not.",
      header,
      `  curl -K - -sS -o /dev/null -w '%{http_code}\\n' -X POST -H 'Content-Type: application/json' -d '{}' ${origin}/v1/events`,
    ].join("\n"),
  })

  return snippets
}

async function copy(text: string, what: string): Promise<boolean> {
  const copied = await copyText(text)

  if (copied) toast.success(`${what} copied`)
  else toast.error("Copy failed: clipboard unavailable. Select the text and copy it instead.")

  return copied
}

/** API tokens (ADR 034 §9). Rendered only for an Admin session; the controller refuses everyone else. */
export function ApiTokensPanel() {
  const { formatTime, timeZone } = useTimeFormat()
  const { tokens, receivedAt, now, isLoading, isStale, mutate } = useApiTokens()
  const { data: correlation } = useCorrelationConfig()
  const [issue, setIssue] = useState<"create" | ApiToken | null>(null)
  const opener = useRef<HTMLButtonElement | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<ApiToken | null>(null)
  const [revokeError, setRevokeError] = useState<string | null>(null)
  const [isRevoking, setIsRevoking] = useState(false)
  const [creator, setCreator] = useState(ANY_CREATOR)
  const createButton = useRef<HTMLButtonElement | null>(null)
  const creatorFilter = useRef<HTMLButtonElement | null>(null)
  const revoked = useRef(false)

  const bearerAdapters = (correlation?.webhook_adapters ?? [])
    .filter((adapter) => adapter.enabled && adapter.auth.type === "bearer")
    .map((adapter) => adapter.name)

  const sourceSuggestions = [...new Set([...BUILT_IN_SOURCES, ...bearerAdapters, ...Object.keys(correlation?.sources ?? {})])]
    .filter((source) => SOURCE_PATTERN.test(source))

  const creators = [...new Set((tokens ?? []).map((token) => token.created_by))].sort()
  const allRows = (tokens ?? []).map((token): TokenRow => ({ token, ...tokenExpiry(token, now) })).sort(compareRows)
  const isShown = ({ token }: TokenRow) => creator === ANY_CREATOR || token.created_by === creator
  const rows = allRows.filter(isShown)

  // Counted before the creator filter, so a filter cannot hide a warning.
  const warnings = allRows.filter((row) => row.warns)
  const urgent = warnings.filter(isUrgent).length
  const soon = warnings.filter((row) => row.state === "soon").length
  const otherExpired = warnings.length - urgent - soon
  const hiddenWarnings = warnings.filter((row) => !isShown(row)).length

  const handleRevoke = async () => {
    if (!revokeTarget) return
    setIsRevoking(true)
    setRevokeError(null)

    try {
      await revokeApiToken(revokeTarget.name)
      toast.success(`Token ${revokeTarget.name} revoked`)
      // Its revoke button disappears, so focus moves to the next action instead.
      revoked.current = true
      setRevokeTarget(null)
      await mutate()
    } catch (e) {
      setRevokeError(e instanceof Error ? apiErrorMessage(e) : "Failed to revoke the token")
    } finally {
      setIsRevoking(false)
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <CardDescription className="max-w-prose text-pretty">
            Named credentials for detectors and automation. An ingest token posts events only as its
            source; operator and admin tokens act as those roles. Revoking takes effect on the next request.
          </CardDescription>
          <Button ref={createButton} size="sm" onClick={() => { opener.current = createButton.current; setIssue("create") }}>
            <Plus className="size-4" aria-hidden="true" />
            Create token
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {/* Always mounted, so a warning or a failed refresh that appears later is announced. */}
        <div role="status" className="space-y-3 text-sm empty:hidden">
          {isStale && (
            <div className="space-y-1 rounded-md border border-warning/60 bg-warning/10 px-3 py-2 text-pretty">
              <p className="font-medium">This token list is stale. It could not be refreshed.</p>
              <p>
                Last received {receivedAt ? formatTime(receivedAt, now) : MISSING}. Tokens may have been used, created or
                revoked since, so a missing warning does not mean all is well.
              </p>
            </div>
          )}
          {warnings.length > 0 && (
            <div className={`space-y-1 rounded-md border px-3 py-2 text-pretty ${urgent > 0 ? "border-destructive/60 bg-destructive/10" : "border-warning/60 bg-warning/10"}`}>
              <p className="font-medium">{countTokens(warnings.length, ["needs", "need"])} attention{creators.length > 1 ? " across all creators" : ""}</p>
              <ul className="list-disc space-y-1 pl-5">
                {urgent > 0 && (
                  <li>
                    {urgent === 1 ? "1 expired ingest token was" : `${urgent} expired ingest tokens were`} used in the last 14 days.
                    This is a possible detector outage, not proof of lost events: check that the detector can still deliver.
                  </li>
                )}
                {soon > 0 && <li>{countTokens(soon, ["expires", "expire"])} within 14 days.</li>}
                {otherExpired > 0 && <li>{countTokens(otherExpired, ["has", "have"])} expired recently.</li>}
              </ul>
              {hiddenWarnings > 0 && <p>{countTokens(hiddenWarnings, ["is", "are"])} hidden by the creator filter.</p>}
            </div>
          )}
        </div>
        {(isStale || hiddenWarnings > 0) && (
          <div className="flex flex-wrap gap-2">
            {isStale && <Button variant="outline" size="sm" onClick={() => { void mutate() }}>Retry</Button>}
            {hiddenWarnings > 0 && (
              <Button variant="outline" size="sm" onClick={() => {
                setCreator(ANY_CREATOR)
                // This button disappears, so focus moves to the filter it cleared.
                creatorFilter.current?.focus()
              }}>
                Clear creator filter
              </Button>
            )}
          </div>
        )}
        {creators.length > 1 && (
          <div className="flex items-center gap-2 text-sm">
            <Label htmlFor="token-creator">Created by</Label>
            <Select value={creator} onValueChange={setCreator}>
              <SelectTrigger ref={creatorFilter} id="token-creator" className="h-8 w-48"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value={ANY_CREATOR}>Anyone</SelectItem>
                {creators.map((name) => <SelectItem key={name} value={name}>{name}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>
        )}
        {isLoading ? (
          <LoadingRows label="Loading API tokens" rows={3} />
        ) : !tokens ? (
          <ErrorState
            title="Unable to load API tokens"
            detail="Tokens keep working; this view could not be refreshed. Retry before creating or revoking one."
            onRetry={() => { void mutate() }}
          />
        ) : rows.length > 0 ? (
          // relative keeps the sr-only header inside the scroller, so it cannot widen the page.
          <div className="relative overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left text-xs text-muted-foreground">
                  <th className="h-9 px-2 font-medium">Name</th>
                  <th className="h-9 px-2 font-medium">State</th>
                  <th className="h-9 px-2 font-medium">Expires ({timeZone})</th>
                  <th className="h-9 px-2 font-medium">Last used ({timeZone})</th>
                  <th className="h-9 px-2 font-medium">Scope</th>
                  <th className="h-9 px-2 font-medium">Source</th>
                  <th className="h-9 px-2 font-medium">POP</th>
                  <th className="h-9 px-2 font-medium">Created by</th>
                  <th className="h-9 px-2 font-medium">Created ({timeZone})</th>
                  <th className="sticky right-0 w-px bg-card"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => {
                  const { token, state } = row

                  return (
                    <tr key={token.token_id} className="border-b border-border/50">
                      <td className="px-2 py-2 font-mono max-sm:min-w-22 max-sm:max-w-22 max-sm:break-all sm:whitespace-nowrap">{token.name}</td>
                      <td className="px-2 py-2 max-sm:min-w-28 max-sm:[&>span]:max-w-24 max-sm:[&>span]:whitespace-normal max-sm:[&>span]:[overflow-wrap:anywhere]">
                        <TokenStatePill row={row} stale={isStale} />
                      </td>
                      <td className="whitespace-nowrap px-2 py-2 text-xs tabular-nums text-muted-foreground">
                        {token.expires_at ? <time dateTime={token.expires_at}>{formatTime(token.expires_at, now)}</time> : "never"}
                      </td>
                      <td className="whitespace-nowrap px-2 py-2 text-xs tabular-nums text-muted-foreground">
                        {token.last_used_at ? (
                          <>
                            <time dateTime={token.last_used_at}>{formatTime(token.last_used_at, now)}</time>
                            {" "}({formatRelative(token.last_used_at, now)})
                          </>
                        ) : "not recorded"}
                      </td>
                      <td className="px-2 py-2"><Tag>{token.scope}</Tag></td>
                      <td className="px-2 py-2 font-mono">{token.source ?? MISSING}</td>
                      <td className="px-2 py-2 font-mono">{token.pop ?? "any"}</td>
                      <td className="px-2 py-2 text-muted-foreground">{token.created_by}</td>
                      <td className="px-2 py-2 text-xs tabular-nums text-muted-foreground"><time dateTime={token.created_at}>{formatTime(token.created_at)}</time></td>
                      <td className="sticky right-0 bg-card px-1 py-2">
                        {state !== "revoked" && (
                          <div className="flex items-center gap-1">
                            <Button variant="outline" size="sm" aria-label={`Rotate ${token.name}`} onClick={(event) => {
                              opener.current = event.currentTarget
                              setIssue(token)
                            }}>
                              Rotate
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="size-8 p-0 text-muted-foreground hover:text-destructive"
                              aria-label={`Revoke ${token.name}`}
                              onClick={() => { setRevokeError(null); setRevokeTarget(token) }}
                            >
                              <Ban className="size-4" aria-hidden="true" />
                            </Button>
                          </div>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="rounded-md border border-dashed">
            <EmptyState
              title={tokens && tokens.length > 0 ? "No tokens from this creator" : "No API tokens"}
              description={tokens && tokens.length > 0 ? "Choose another creator to see their tokens." : "Create one token per detector and per automation. A token is shown once, when it is created."}
            />
          </div>
        )}
        {rows.length > 0 && (
          <p className="text-xs text-muted-foreground text-pretty">
            Last use is approximate. No recorded use does not mean a token is unused.
          </p>
        )}
      </CardContent>

      {issue && (
        <IssueTokenDialog
          original={issue === "create" ? null : issue}
          tokens={tokens ?? []}
          now={now}
          onClose={() => setIssue(null)}
          restoreFocus={() => (opener.current?.isConnected ? opener.current : createButton.current)?.focus()}
          sources={sourceSuggestions}
          bearerAdapters={bearerAdapters}
          refresh={() => { void mutate().catch(() => { /* The panel reports stale metadata. */ }) }}
        />
      )}

      <AlertDialog open={revokeTarget !== null} onOpenChange={(open) => { if (!open && !isRevoking) setRevokeTarget(null) }}>
        <AlertDialogContent onCloseAutoFocus={(event) => {
          if (!revoked.current) return
          revoked.current = false
          event.preventDefault()
          createButton.current?.focus()
        }}>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke {revokeTarget?.name}?</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-2 text-pretty">
                <p>
                  {revokeTarget?.scope === "ingest" ? <>Bound to source <span className="font-mono">{revokeTarget.source}</span>. </> : <>Scope {revokeTarget?.scope}. </>}
                  Last used {revokeTarget?.last_used_at ? <time dateTime={revokeTarget.last_used_at}>{formatTime(revokeTarget.last_used_at)}</time> : "not recorded"}.
                </p>
                <p>Every request with this token gets 401 from its next request on. Revoking cannot be undone, and the name is never reused.</p>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          {revokeError && <p role="alert" className="break-words text-sm text-destructive">{revokeError}</p>}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={isRevoking}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={(event) => { event.preventDefault(); void handleRevoke() }}
              disabled={isRevoking}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {isRevoking ? <RefreshCw className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" /> : null}
              Revoke
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  )
}

interface CreatedSecret {
  name: string
  scope: TokenScope
  source: string | null
  token: string
}

interface UnresolvedAttempt {
  name: string
  conflict: boolean
}

/** A coded refusal before any write from this request; an unknown outcome is not one. */
function isDefiniteRotationRefusal(error: Error): error is ApiError {
  return error instanceof ApiError && (
    (error.status >= 400 && error.status < 500)
    || error.code === "standby"
    || error.code === "fence_lost"
    || error.code === "shutting_down"
  )
}

function replacementName(original: string, tokens: ApiToken[]) {
  const used = new Set(tokens.map((token) => token.name))
  const suffix = /-r(\d+)$/.exec(original)
  const stem = suffix ? original.slice(0, suffix.index) : original
  let next = suffix ? BigInt(suffix[1]) + BigInt(1) : BigInt(1)

  for (;;) {
    const ending = `-r${next}`

    // A carry out of the longest possible suffix leaves no room for a stem.
    if (ending.length >= 58) {
      next = BigInt(1)
      continue
    }

    const candidate = stem.slice(0, 58 - ending.length) + ending

    if (!used.has(candidate)) return candidate
    next++
  }
}

function IssueTokenDialog({ original, tokens, now, onClose, restoreFocus, sources, bearerAdapters, refresh }: {
  original: ApiToken | null
  tokens: ApiToken[]
  now: number
  onClose: () => void
  restoreFocus: () => void
  sources: string[]
  bearerAdapters: string[]
  refresh: () => void
}) {
  const id = useId()
  const { formatTime } = useTimeFormat()
  const current = original && tokens.find((token) => token.token_id === original.token_id)
  const unavailable = original && (!current || current.revoked_at !== null)
  const expired = original?.expires_at && Date.parse(original.expires_at) <= now
  const [name, setName] = useState(() => original ? replacementName(original.name, tokens) : "")
  const [scope, setScope] = useState<TokenScope>("ingest")
  const [source, setSource] = useState("")
  const [pop, setPop] = useState("")
  const [expiry, setExpiry] = useState<(typeof EXPIRY_DAYS)[number] | "">(original?.expires_at ? "" : "never")
  const [confirmedNever, setConfirmedNever] = useState(false)
  const needsConfirmation = original?.expires_at && expiry === "never"
  const [uncertain, setUncertain] = useState<{ name: string; expires_at: string | null } | null>(null)
  const [unresolved, setUnresolved] = useState<UnresolvedAttempt[]>([])
  const [collision, setCollision] = useState(false)
  const form = useRef<HTMLFormElement>(null)
  const pending = useRef(false)
  const [submitted, setSubmitted] = useState(false)
  const [isCreating, setIsCreating] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // The secret lives only here, and only until the dialog closes (ADR 034 §9).
  const [created, setCreated] = useState<CreatedSecret | null>(null)
  const [copied, setCopied] = useState(false)
  const [confirmDiscard, setConfirmDiscard] = useState(false)
  const [apiBase, setApiBase] = useState(initialApiBase)

  const nameError = !NAME_PATTERN.test(name) ? "Lowercase letters, digits and hyphens, starting with a letter or digit; at most 58 characters." : null
  const sourceError = !original && scope === "ingest" && !SOURCE_PATTERN.test(source) ? "An ingest token needs a source: lowercase letters, digits, hyphens and underscores." : null
  const popError = pop !== "" && !/^[!-~]{1,64}$/.test(pop) ? "1 to 64 printable characters without spaces." : null

  const requestClose = () => {
    if (pending.current) return

    // Closing before the secret is copied loses it for good: ask once.
    if (created && !copied && !confirmDiscard) {
      setConfirmDiscard(true)

      return
    }

    onClose()
  }

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()
    setSubmitted(true)

    if (pending.current || collision || unavailable || nameError || sourceError || popError || !expiry || (needsConfirmation && !confirmedNever)) return
    pending.current = true
    setIsCreating(true)
    setError(null)

    // Freeze the absolute deadline as well as the name across an ambiguous reply.
    const request = uncertain ?? {
      name,
      expires_at: expiry === "never" ? null : new Date(Date.now() + Number(expiry) * 86_400_000).toISOString(),
    }

    try {
      const response = original ? await rotateApiToken(original.name, request) : await createApiToken({
        name,
        scope,
        ...(scope === "ingest" && { source }),
        ...(pop && { pop }),
        ...(request.expires_at && { expires_at: request.expires_at }),
      })

      // Losing the tab, role or identity unmounts this form. Never pass a late receipt to another dialog.
      if (!form.current) return

      if (response?.name !== name || !isText(response.token) || !/^prefixd_[A-Za-z0-9_-]{43}$/.test(response.token)
        || (original && (response.scope !== original.scope || response.source !== original.source || response.pop !== original.pop))) {
        throw new Error("Missing or inconsistent token receipt")
      }

      setCreated({ name, scope: response.scope, source: response.source, token: response.token })
      setUncertain(null)
      refresh()
    } catch (e) {
      if (!form.current) return
      const failure = e instanceof Error ? e : new Error("Failed to update the token")

      if (!original) {
        setError(apiErrorMessage(failure))

        return
      }

      const prior = uncertain

      if (isDefiniteRotationRefusal(failure)) {
        const conflict = failure.status === 409

        if (prior) {
          setUncertain(null)
          setUnresolved((attempts) => [...attempts, { name: prior.name, conflict }])
        }

        if (conflict) {
          setCollision(true)
          setError(prior ? null : "This name is already used. Check the creator and rotation audit before choosing another name. Never revoke an unrelated token.")
        } else {
          setError(apiErrorMessage(failure))
        }
      } else {
        setUncertain(request)
      }

      refresh()
    } finally {
      pending.current = false
      setIsCreating(false)
    }
  }

  const changeApiBase = (value: string) => {
    setApiBase(value)

    try {
      window.localStorage.setItem(API_BASE_KEY, value)
    } catch {
      // Storage unavailable: the field still drives this dialog's snippets.
    }
  }

  const snippets = created ? tokenSnippets(created, apiBase.trim().replace(/\/+$/, ""), bearerAdapters) : []

  const unresolvedNotes = unresolved.length > 0 ? (
    <div role="alert" className="space-y-1 rounded-md border border-warning/60 bg-warning/10 p-3 text-xs [overflow-wrap:anywhere]">
      {unresolved.map((attempt, index) => (
        <p key={`${attempt.name}-${index}`}>
          {attempt.conflict ? (
            <>
              The earlier request for <strong>{attempt.name}</strong> probably succeeded: its name is already used and its secret is lost.
              Confirm the token's creator and rotation audit, then revoke it if it is yours before issuing under a new name.
            </>
          ) : (
            <>
              The outcome of the earlier request for <strong>{attempt.name}</strong> is still unknown until it is checked.
              Check the token list, creator and rotation audit.
            </>
          )}
        </p>
      ))}
    </div>
  ) : null

  return (
    <Dialog open onOpenChange={(next) => { if (!next) requestClose() }}>
      <DialogContent className="max-h-[90dvh] overflow-y-auto bg-card sm:max-w-2xl" onCloseAutoFocus={(event) => {
        event.preventDefault()
        restoreFocus()
      }}>
        {created ? (
          // min-w-0 lets the snippets scroll inside the dialog instead of widening it.
          <div className="grid min-w-0 gap-4 [&>*]:min-w-0">
            <DialogHeader>
              <DialogTitle className="break-all pr-5 text-sm">Token {created.name} created</DialogTitle>
              <DialogDescription className="text-pretty text-xs">
                Copy the token now. It is shown only once: prefixd stores only its hash, and closing this dialog clears it.
              </DialogDescription>
            </DialogHeader>
            {unresolvedNotes}
            {original && (
              <p className="rounded-md border bg-muted/40 p-3 text-sm [overflow-wrap:anywhere]">
                Install the new token on every client, reload each one and confirm delivery.
                Then revoke <strong>{original.name}</strong> separately. Rotation did not revoke it or extend its expiry.
              </p>
            )}
            <div className="space-y-1.5">
              <Label htmlFor={`${id}-secret`}>Token</Label>
              <div className="flex gap-2">
                <Input id={`${id}-secret`} readOnly value={created.token} className="h-9 font-mono text-xs" spellCheck={false} autoComplete="off" onFocus={(event) => event.currentTarget.select()} />
                <Button type="button" size="sm" className="h-9 shrink-0" autoFocus onClick={async () => {
                  if (await copy(created.token, "Token")) {
                    setCopied(true)
                    setConfirmDiscard(false)
                  }
                }}>
                  <Copy className="size-4" aria-hidden="true" />
                  Copy token
                </Button>
              </div>
            </div>
            <section aria-labelledby={`${id}-snippets`} className="space-y-3">
              <h3 id={`${id}-snippets`} className="text-xs font-semibold">Set up the client</h3>
              <div className="space-y-1.5">
                <Label htmlFor={`${id}-api`}>Controller API URL</Label>
                <Input id={`${id}-api`} type="url" value={apiBase} onChange={(event) => changeApiBase(event.target.value)} className="h-9 font-mono text-xs"
                  spellCheck={false} autoComplete="off" aria-describedby={`${id}-api-help`} />
                <p id={`${id}-api-help`} className="text-xs text-muted-foreground">
                  Must reach the controller API (the nginx ingress, or the controller on port 8080), not the dashboard alone.
                </p>
              </div>
              {snippets.map((snippet) => (
                <div key={snippet.title} className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-xs font-medium">{snippet.title}</p>
                    <Button type="button" variant="ghost" size="sm" className="h-7" onClick={() => { void copy(snippet.text, snippet.title) }} aria-label={`Copy ${snippet.title}`}>
                      <Copy className="size-3.5" aria-hidden="true" />
                    </Button>
                  </div>
                  <pre className="whitespace-pre-wrap break-all rounded-md border bg-muted/40 p-2 font-mono text-xs">{snippet.text}</pre>
                </div>
              ))}
            </section>
            {confirmDiscard && (
              <div role="alert" className="space-y-2 rounded-md border border-warning/50 bg-warning/10 p-3 text-xs">
                <p>The token has not been copied. Once this dialog closes it cannot be shown again; you would have to create another token.</p>
                <div className="flex flex-wrap gap-2">
                  <Button autoFocus type="button" size="sm" variant="outline" onClick={() => setConfirmDiscard(false)}>Keep it open</Button>
                  <Button type="button" size="sm" variant="destructive" onClick={onClose}>Close without copying</Button>
                </div>
              </div>
            )}
            <DialogFooter>
              <Button type="button" size="sm" onClick={requestClose}>Done</Button>
            </DialogFooter>
          </div>
        ) : (
          <form ref={form} onSubmit={handleSubmit} noValidate className="grid min-w-0 gap-4 [&>*]:min-w-0">
            {original ? (
              <>
                <DialogHeader>
                  <DialogTitle className="pr-5 text-sm [overflow-wrap:anywhere]">Rotate {original.name}</DialogTitle>
                  <DialogDescription className="text-xs">
                    {expired ? "Recovery only: this token has expired. There is no overlap." : "The original keeps working until it expires or you revoke it."}
                    {" "}The replacement keeps these bindings.
                  </DialogDescription>
                </DialogHeader>
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-md border bg-muted/40 p-3 text-xs [overflow-wrap:anywhere] [&>dt]:text-muted-foreground">
                  <dt>Scope</dt><dd>{original.scope}</dd>
                  <dt>Source</dt><dd>{original.source ?? MISSING}</dd>
                  <dt>POP</dt><dd>{original.pop ?? "any POP"}</dd>
                  <dt>Expires</dt><dd>{original.expires_at ? formatTime(original.expires_at, now) : "never"}</dd>
                  <dt>Last used</dt><dd>{current?.last_used_at ? formatTime(current.last_used_at, now) : "not recorded"}</dd>
                </dl>
              </>
            ) : <DialogHeader>
              <DialogTitle className="text-sm">Create API token</DialogTitle>
              <DialogDescription className="text-pretty text-xs">
                Use one token per detector or automation, so each can be revoked on its own and audited as{" "}
                <span className="font-mono">token:&lt;name&gt;</span>.
              </DialogDescription>
            </DialogHeader>}
            {unresolvedNotes}
            <div className="space-y-1.5">
              <Label htmlFor={`${id}-name`}>{original ? "Replacement name" : "Name"}</Label>
              <Input id={`${id}-name`} value={name} disabled={isCreating || !!uncertain} onChange={(event) => {
                setName(event.target.value)
                setCollision(false)
                setError(null)
              }} placeholder="fnm-pop1" className="h-9 font-mono" spellCheck={false} autoComplete="off"
                aria-invalid={submitted && Boolean(nameError)} aria-describedby={`${id}-name-help`} />
              <p id={`${id}-name-help`} className={submitted && nameError ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>
                {submitted && nameError ? nameError : "Unique forever: a revoked name is never reused."}
              </p>
            </div>
            {!original && <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor={`${id}-scope`}>Scope</Label>
                <Select value={scope} onValueChange={(value) => { if (value === "ingest" || value === "operator" || value === "admin") setScope(value) }}>
                  <SelectTrigger id={`${id}-scope`} className="h-9"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ingest">ingest (a detector)</SelectItem>
                    <SelectItem value="operator">operator</SelectItem>
                    <SelectItem value="admin">admin</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              {scope === "ingest" && (
                <div className="space-y-1.5">
                  <Label htmlFor={`${id}-source`}>Source</Label>
                  <Input id={`${id}-source`} list={`${id}-sources`} value={source} onChange={(event) => setSource(event.target.value)} placeholder="fastnetmon" className="h-9 font-mono" spellCheck={false} autoComplete="off"
                    aria-invalid={submitted && Boolean(sourceError)} aria-describedby={`${id}-source-help`} />
                  <datalist id={`${id}-sources`}>
                    {sources.map((candidate) => <option key={candidate} value={candidate} />)}
                  </datalist>
                  <p id={`${id}-source-help`} className={submitted && sourceError ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>
                    {submitted && sourceError ? sourceError : "The only source this token can post as."}
                  </p>
                </div>
              )}
            </div>}
            {!original && scope !== "ingest" && (
              <p className="text-xs text-muted-foreground">
                {scope === "admin" ? "An admin token reaches every Admin route except tokens, operator accounts and passwords." : "An operator token reaches what the Operator role reaches, except the ingest routes."}
              </p>
            )}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {!original && <div className="space-y-1.5">
                <Label htmlFor={`${id}-pop`}>POP (optional)</Label>
                <Input id={`${id}-pop`} value={pop} onChange={(event) => setPop(event.target.value)} placeholder="any POP" className="h-9 font-mono" spellCheck={false} autoComplete="off"
                  aria-invalid={submitted && Boolean(popError)} aria-describedby={`${id}-pop-help`} />
                <p id={`${id}-pop-help`} className={submitted && popError ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>
                  {submitted && popError ? popError : "Accepted only by controllers with this POP. Empty means every POP on this database."}
                </p>
              </div>}
              <div className="space-y-1.5">
                <Label htmlFor={`${id}-expiry`}>{original ? "Replacement expiry" : "Expiry"}</Label>
                <Select disabled={isCreating || !!uncertain} value={expiry} onValueChange={(value) => {
                  const match = EXPIRY_DAYS.find((days) => days === value)

                  if (match) setExpiry(match)
                  setConfirmedNever(false)
                }}>
                  <SelectTrigger id={`${id}-expiry`} className="h-9" aria-describedby={`${id}-expiry-help`}><SelectValue placeholder="Choose an expiry" /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="never">Never</SelectItem>
                    <SelectItem value="30">30 days</SelectItem>
                    <SelectItem value="90">90 days</SelectItem>
                    <SelectItem value="365">365 days</SelectItem>
                  </SelectContent>
                </Select>
                <p id={`${id}-expiry-help`} className="text-xs text-muted-foreground">
                  {(original?.scope ?? scope) === "ingest" ? "After expiry, the detector cannot deliver events with this token." : "After expiry, clients must use a different token."}
                </p>
              </div>
            </div>
            {needsConfirmation && (
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={confirmedNever} disabled={isCreating || !!uncertain} onChange={(event) => setConfirmedNever(event.target.checked)} />
                I understand the replacement will never expire.
              </label>
            )}
            {uncertain && (
              <p role="alert" className="rounded-md border border-warning/60 bg-warning/10 p-3 text-sm [overflow-wrap:anywhere]">
                Outcome unknown for <strong>{uncertain.name}</strong>. Check the token list, creator and rotation audit.
                An absent token may still be in flight. Retry only the identical request. If the secret was lost,
                revoke only the confirmed replacement before issuing under a fresh name.
              </p>
            )}
            {unavailable && <p role="alert" className="text-sm text-destructive">The original is revoked or no longer listed. Rotation is unavailable.</p>}
            {error && <p role="alert" className="break-words rounded-md border border-destructive/50 bg-destructive/10 p-2 text-xs text-destructive">{error}</p>}
            <DialogFooter>
              <Button type="button" variant="outline" size="sm" onClick={requestClose} disabled={isCreating}>Cancel</Button>
              <Button type="submit" size="sm" disabled={isCreating || collision || !!unavailable || !expiry || (!!needsConfirmation && !confirmedNever)}>
                {isCreating ? <RefreshCw className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" /> : null}
                {uncertain ? "Retry same request" : original ? "Issue replacement" : "Create token"}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
