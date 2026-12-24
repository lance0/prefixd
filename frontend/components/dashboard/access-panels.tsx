"use client"

import type { ReactNode } from "react"
import { CalendarClock, CalendarPlus, Fingerprint, History, KeyRound, MapPin, Radar, RefreshCw, Trash2, Building2 } from "lucide-react"
import { ConfirmRemoval } from "@/components/dashboard/confirm-removal"
import { Fact, Heading, Id, MoreLink, PanelFrame, Statement, type PanelProps } from "@/components/dashboard/details"
import { Ago, StatusDot, StatusIcon } from "@/components/dashboard/rule-parts"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { isIdle, roleOf, stateOf, works } from "@/lib/access"
import type { OperatorInfo, SsoAccount } from "@/lib/api"
import { isUrgent, type TokenRow } from "@/lib/tokens"

const LINK = "rounded-sm py-0.5 text-left underline underline-offset-4"

/** The tokens of this page, and whether their list could be read again. */
export interface Tokens {
  /** Undefined while they are not known. */
  rows: TokenRow[] | undefined
  isLoading: boolean
  isOld: boolean
  now: number
}

function Moment({ at }: { at: string }) {
  const { formatTime } = useTimeFormat()

  return <><Ago at={at} /><time dateTime={at} className="block text-muted-foreground tabular-nums">{formatTime(at)}</time></>
}

const Quiet = ({ children }: { children: ReactNode }) => <span className="text-muted-foreground">{children}</span>

/** What still works after an account is gone. */
function OwnTokens({ name, tokens: { rows, isLoading, isOld, now }, onSelect }: { name: string; tokens: Tokens; onSelect: (id: string) => void }) {
  const made = rows?.filter((row) => row.token.created_by === name) ?? []
  const own = made.filter(works)
  const ended = made.length - own.length

  if (rows && made.length === 0) return null

  return (
    <section aria-label="Working tokens made with this account">
      <Heading aside={own.length > 1 ? own.length : null}>Working tokens made with this account</Heading>
      {own.length > 0 ? <p className="mb-1.5 text-pretty text-muted-foreground">{own.length === 1 ? "It keeps" : "They keep"} working when the account is deleted. Revoke {own.length === 1 ? "it" : "them"} too if nobody should use {own.length === 1 ? "it" : "them"} any more.</p>
        : rows ? <p>None</p>
          : isLoading ? <div role="status" aria-label="Loading the tokens"><Skeleton className="h-10" /></div>
            : <p className="text-pretty text-warning">They could not be read. Tokens keep working when the account that made them is deleted.</p>}
      <ul className="max-h-60 overflow-y-auto">
        {own.map((row) => {
          const { tone, words } = stateOf(row, now, isOld)

          return (
            <li key={row.token.token_id} className="flex items-center justify-between gap-3 py-1">
              <button type="button" data-opens={row.token.token_id} onClick={() => onSelect(row.token.token_id)} className={`min-w-0 truncate font-mono text-[0.8125rem] ${LINK}`}>{row.token.name}</button>
              <span className="flex shrink-0 items-center gap-2 text-muted-foreground"><StatusDot tone={tone} />{words}</span>
            </li>
          )
        })}
      </ul>
      {ended > 0 ? <p className="mt-1 text-pretty text-muted-foreground">{ended}{own.length > 0 ? " more" : ""} made with it {ended === 1 ? "is" : "are"} revoked or expired. A search for <bdi className="wrap-anywhere">{name}</bdi> finds {ended === 1 ? "it" : "them"}.</p> : null}
    </section>
  )
}

interface PersonPanelProps extends PanelProps {
  person: OperatorInfo
  isMe: boolean
  /** Nobody may change an account without a session of an admin. */
  canManage: boolean
  tokens: Tokens
  /** Why the last removal did not work. */
  error: string | null
  onPassword: () => void
  onDelete: () => Promise<void>
  onSelect: (id: string) => void
}

/** A local account: what it may do, and how to take that away. */
export function PersonPanel({ person, isMe, canManage, tokens, error, onPassword, onDelete, onSelect, ...props }: PersonPanelProps) {
  const { username, role, created_at: created, created_by: by, last_login_at: last } = person
  const { label, lead, sentence } = roleOf(role)

  return (
    <PanelFrame {...props} title={<bdi>{username}</bdi>} isAddress={false} note={isMe ? `${label}, this is you` : label} actions={canManage ? (
      <>
        <Button variant="outline" size="sm" onClick={onPassword} aria-label={`Change password for ${username}`}><KeyRound aria-hidden="true" />Change password</Button>
        {isMe ? null : (
          <ConfirmRemoval
            trigger={<Button variant="outline" size="sm" aria-label={`Delete ${username}`} className="text-destructive"><Trash2 aria-hidden="true" />Delete</Button>}
            title="Delete operator?"
            action="Delete"
            onConfirm={onDelete}
          >
            This will permanently delete the operator <span className="font-medium">{username}</span>.
            This action cannot be undone.
          </ConfirmRemoval>
        )}
      </>
    ) : null}>
      {error ? <p role="alert" className="text-pretty text-destructive wrap-anywhere">{error}</p> : null}
      <Statement icon={<StatusIcon tone={role === "viewer" ? "muted" : "ok"} className="mt-0.5" />} lead={lead} rest={sentence} />
      <dl>
        <Fact icon={History} label="Last sign-in">{last ? <Moment at={last} /> : <Quiet>None recorded</Quiet>}</Fact>
        <Fact icon={CalendarPlus} label="Added"><Moment at={created} /><Quiet>{by === null ? "By whom is not recorded" : <>by <bdi className="wrap-anywhere">{by}</bdi></>}</Quiet></Fact>
      </dl>
      {canManage ? <OwnTokens name={username} tokens={tokens} onSelect={onSelect} /> : null}
      <section aria-label="Taking the access away">
        <Heading>{isMe ? "Your own account" : "Taking the access away"}</Heading>
        <p className="text-pretty text-muted-foreground">
          {!canManage ? "Only a signed-in admin can do that here."
            : isMe ? "You can't delete it yourself; another admin can. A new password signs you out everywhere, also here."
              : "Deleting the account ends all its sessions at once, and so does a new password. A page that is open keeps showing the live events until it is closed, but can change nothing. A role can't be changed: delete the account and add it again."}
        </p>
      </section>
    </PanelFrame>
  )
}

interface DirectoryPanelProps extends PanelProps {
  account: SsoAccount
  isMe: boolean
  tokens: Tokens
  error: string | null
  onDelete: () => Promise<void>
  onSelect: (id: string) => void
}

/** Somebody who signed in with SSO. */
export function DirectoryPanel({ account, isMe, tokens, error, onDelete, onSelect, ...props }: DirectoryPanelProps) {
  const { actor, display_name: name, issuer, subject, first_login_at: first, last_login_at: last, deleted_at: deleted } = account

  return (
    <PanelFrame {...props} title={<bdi>{name ?? subject}</bdi>} isAddress={false} note={isMe ? "Directory account, this is you" : "Directory account"} actions={deleted || isMe ? null : (
      <ConfirmRemoval
        trigger={<Button variant="outline" size="sm" aria-label={`Delete directory account ${actor}`} className="text-destructive"><Trash2 aria-hidden="true" />Delete</Button>}
        title="Delete directory account?"
        action="Delete"
        onConfirm={onDelete}
      >
        This ends every SSO session for <bdi className="font-medium">{name ?? subject}</bdi>{" "}
        (<span className="break-all font-mono">{actor}</span>). It is not a ban: while they still have
        a mapped group, they can sign in again. Remove their access at the identity provider first. A live
        event feed that is already open stays open until its session would have ended. API tokens and local
        accounts they created are not affected.
      </ConfirmRemoval>
    )}>
      {error && !deleted ? <p role="alert" className="text-pretty text-destructive">{error}</p> : null}
      {deleted ? <Statement icon={<StatusIcon tone="muted" className="mt-0.5" />} lead={<>Deleted <Ago at={deleted} /></>} rest="It stays here, so that its audit ID can be matched. It is no ban: with a mapped group the person can sign in again." />
        : <Statement icon={<StatusIcon tone="muted" className="mt-0.5" />} lead="The directory gives the role" rest="It comes with each sign-in, so it is not known here." />}
      <dl>
        <Fact icon={History} label="Last sign-in"><Moment at={last} /></Fact>
        <Fact icon={CalendarPlus} label="First sign-in"><Moment at={first} /></Fact>
        <Fact icon={Fingerprint} label="Audit ID"><Id name="the audit ID">{actor}</Id>{name ? <span className="block text-pretty text-muted-foreground">Go by this and not by the name: it comes from the identity provider, and people may be able to choose it.</span> : null}</Fact>
        <Fact icon={Building2} label="Issuer">{issuer}</Fact>
        <Fact icon={KeyRound} label="Subject"><bdi className="font-mono text-xs">{subject}</bdi></Fact>
      </dl>
      <OwnTokens name={actor} tokens={tokens} onSelect={onSelect} />
    </PanelFrame>
  )
}

/** The one sentence about a token, and why it says so. */
function verdictOf(row: TokenRow, now: number, isOld: boolean): { lead: string; rest: string } {
  const { token } = row
  const { words } = stateOf(row, now, isOld)

  if (isUrgent(row)) return { lead: words, rest: "It was used in the last 14 days, so a detector may be locked out. Check that the detector can still deliver." }

  if (row.state === "revoked") return { lead: words, rest: "It can't be used again, and its name is never free again." }

  if (!works(row)) return { lead: words, rest: "Requests with it are refused." }

  if (isIdle(token.last_used_at, token.created_at, now)) return { lead: `${words}, but no use recorded for 30 days`, rest: "The record can miss a use, so ask before you revoke it." }

  if (row.state === "soon") return { lead: words, rest: "Rotate it before then: the new one gets the same rights, and both work until this one ends." }

  return { lead: words, rest: "" }
}

const SCOPES = {
  ingest: ["Reports only", "It posts reports as its one source, and nothing else."],
  operator: ["Like an operator", "It adds and withdraws rules, but posts no reports."],
  admin: ["Like an admin", "It changes everything except accounts, passwords and tokens."],
} as const

interface TokenPanelProps extends PanelProps {
  row: TokenRow
  now: number
  isOld: boolean
  /** Null when it is not known whether that account is still there. */
  hasCreator: boolean | null
  onRotate: () => void
  onRevoke: () => void
}

export function TokenPanel({ row, now, isOld, hasCreator, onRotate, onRevoke, ...props }: TokenPanelProps) {
  const { formatTime } = useTimeFormat()
  const { token, state } = row
  const { name, scope, source, pop, created_at: created, created_by: by, expires_at: end, last_used_at: used } = token
  const { lead, rest } = verdictOf(row, now, isOld)
  const [scopeWords, scopeRest] = SCOPES[scope]

  return (
    <PanelFrame {...props} title={name} note="API token" actions={state === "revoked" ? null : (
      <>
        <Button variant="outline" size="sm" onClick={onRotate} aria-label={`Rotate ${name}`}><RefreshCw aria-hidden="true" />Rotate</Button>
        <Button variant="outline" size="sm" onClick={onRevoke} aria-label={`Revoke ${name}`} className="text-destructive"><Trash2 aria-hidden="true" />Revoke</Button>
      </>
    )}>
      <Statement icon={<StatusIcon tone={stateOf(row, now, isOld).tone} className="mt-0.5" />} lead={lead} rest={rest} />
      <dl>
        <Fact icon={KeyRound} label="Rights">{scopeWords}<span className="block text-pretty text-muted-foreground">{scopeRest}</span></Fact>
        {source === null ? null : <Fact icon={Radar} label="Source"><span className="font-mono text-[0.8125rem]">{source}</span></Fact>}
        <Fact icon={MapPin} label="Location">{pop === null ? "Any location with this database" : <span className="font-mono text-[0.8125rem]">{pop}</span>}</Fact>
        <Fact icon={History} label="Last use">{used ? <><time dateTime={used} className="tabular-nums">{formatTime(used, now)}</time><span className="block text-muted-foreground">Approximate</span></> : <>None recorded<span className="block text-pretty text-muted-foreground">That does not mean it is unused</span></>}</Fact>
        <Fact icon={CalendarClock} label="Expires">{end ? <time dateTime={end} className="tabular-nums">{formatTime(end, now)}</time> : "Never"}</Fact>
        <Fact icon={CalendarPlus} label="Made"><time dateTime={created} className="tabular-nums">{formatTime(created, now)}</time><Quiet><span className="block">by <bdi className="wrap-anywhere">{by}</bdi>{hasCreator === false ? ", who has no account now" : ""}</span></Quiet></Fact>
      </dl>
      {source === null ? null : <nav aria-label="More about this token"><MoreLink icon={Radar} href={`/correlation?id=${encodeURIComponent(source)}`}>Detector {source}</MoreLink></nav>}
    </PanelFrame>
  )
}
