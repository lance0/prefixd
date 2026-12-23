import type { ApiToken } from "@/lib/api"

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

export interface TokenRow extends TokenExpiry {
  token: ApiToken
}

/** An expired ingest token that was in use: its detector may be locked out. */
export function isUrgent({ token, state }: TokenRow): boolean {
  return state === "expired-recently-used" && token.scope === "ingest"
}

const STATE_ORDER: Record<TokenState, number> = { soon: 1, active: 2, "expired-recently-used": 3, expired: 3, revoked: 4 }

export function compareRows(a: TokenRow, b: TokenRow): number {
  const rank = (row: TokenRow) => isUrgent(row) ? 0 : STATE_ORDER[row.state]
  const byRank = rank(a) - rank(b)

  if (byRank !== 0) return byRank
  const byExpiry = a.state === "soon" ? Date.parse(a.token.expires_at ?? "") - Date.parse(b.token.expires_at ?? "") : 0

  return byExpiry || a.token.name.localeCompare(b.token.name)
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

/** The next free name: fnm-r1, fnm-r2. Names of revoked tokens are never free again. */
export function replacementName(original: string, tokens: ApiToken[]): string {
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
