"use client"

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { Plus } from "lucide-react"
import { DirectoryPanel, PersonPanel, TokenPanel, type Tokens } from "@/components/dashboard/access-panels"
import { AddPersonDialog, PasswordDialog } from "@/components/dashboard/account-dialogs"
import { Block } from "@/components/dashboard/block"
import { detailsOrTitle, elementOf, UnloadedPanel, WithDetails } from "@/components/dashboard/details"
import { Filters, ItemRow, Name, Refusal, SelectFilter, TextFilter, type Option } from "@/components/dashboard/list"
import { PageHeader } from "@/components/dashboard/page-header"
import { Ago, StatusDot, StatusIcon } from "@/components/dashboard/rule-parts"
import { EmptyState, ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { IssueTokenDialog, RevokeTokenDialog } from "@/components/dashboard/token-dialogs"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { useApiTokens, useCorrelationConfig, useHealth, useOperators, useSsoAccounts } from "@/hooks/use-api"
import { useAuth } from "@/hooks/use-auth"
import { usePermissions } from "@/hooks/use-permissions"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { comparePeople, isIdle, roleOf, ROLES, stateOf, tokenWords, works } from "@/lib/access"
import { apiErrorCode, deleteOperator, deleteSsoAccount, requestOutcomeUnknown, type ApiToken, type OperatorInfo, type SsoAccount } from "@/lib/api"
import { detectorSources } from "@/lib/detector-sources"
import { MISSING } from "@/lib/format"
import type { Tone } from "@/lib/rule-row"
import { compareRows, isUrgent, tokenExpiry, type TokenRow } from "@/lib/tokens"
import { cn } from "@/lib/utils"

const TITLE = { title: "Access", note: "Who can sign in, and which programs have a token." }
const FILTERS = ["q", "show"] as const
const SHOW_OPTIONS: Option[] = [{ value: "", label: "All access" }, { value: "change", label: "Can change rules" }, { value: "idle", label: "No use recorded for 30 days" }]
const CHOICES = { show: SHOW_OPTIONS }
const PEOPLE_COLUMNS = "@2xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1.3fr)_minmax(0,.8fr)_minmax(0,1fr)]"
const TOKEN_COLUMNS = "@2xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1.3fr)_minmax(0,.8fr)_minmax(0,1fr)]"
const PAGE = 25
const LINK = "rounded-sm py-0.5 underline underline-offset-4"

const number = (value: number) => value.toLocaleString("en-US")
const several = (count: number, one: string) => `${number(count)} ${count === 1 ? one : `${one}s`}`
const listText = new Intl.ListFormat("en-US")

/** The page of the accounts and the tokens. Another person who signs in starts it anew, so nothing of the one before is left. */
export function AccessView() {
  const { operator } = useAuth()
  const { settled, apiOnly, canListOperators, role } = usePermissions()

  if (canListOperators) return <Access key={operator?.id} />

  return (
    <div className="grid gap-4">
      <PageHeader {...TITLE} />
      <Card className="gap-0 py-0">
        {!settled ? <LoadingRows label="Loading who has access" rows={5} />
          : apiOnly ? <EmptyState title="Client certificates give the access" description="This controller has no accounts for the dashboard and takes no tokens. Its settings say which certificates it trusts." />
            : role === undefined ? <ErrorState title="Who has access could not be read" detail="The controller did not say who may see it. The page tries again by itself." />
              : <EmptyState title="Only an admin can see who has access" description={`You are signed in as ${operator?.username ?? "somebody"}, ${role === "operator" ? "an operator" : "a viewer"}. An admin also sets passwords.`} />}
      </Card>
    </div>
  )
}

type Open =
  | { kind: "add" | "create" }
  | { kind: "password"; person: OperatorInfo }
  | { kind: "rotate" | "revoke"; token: ApiToken }

const NO_PEOPLE: OperatorInfo[] = []
const NO_ACCOUNTS: SsoAccount[] = []

function Access() {
  const { operator } = useAuth()
  const { canManageIdentity } = usePermissions()
  const { values: { q, show }, refusal, isFiltered, change, clear, cleared, selected, select } = useUrlFilters(FILTERS, undefined, CHOICES)
  const people = useOperators()
  const directory = useSsoAccounts(canManageIdentity)
  const list = useApiTokens(canManageIdentity)
  const { data: correlation } = useCorrelationConfig()
  const { now, isStale: isOld } = list
  const [open, setOpen] = useState<Open | null>(null)
  const [failure, setFailure] = useState<{ id: string; text: string } | null>(null)
  const [done, setDone] = useState<ReactNode>(null)
  const opener = useRef<HTMLElement | null>(null)
  const notice = useRef<HTMLDivElement>(null)
  const [deleted, setDeleted] = useState<string>()

  const rows = useMemo(() => list.tokens?.map((token): TokenRow => ({ token, ...tokenExpiry(token, now) })).toSorted(compareRows), [list.tokens, now])
  const tokens: Tokens = { rows, isLoading: list.isLoading, isOld, now }
  const sorted = useMemo(() => (people.data ?? NO_PEOPLE).toSorted(comparePeople), [people.data])
  const accounts = useMemo(() => (directory.data ?? NO_ACCOUNTS).toSorted((a, b) => Number(a.deleted_at !== null) - Number(b.deleted_at !== null)), [directory.data])
  const { bearerAdapters, sourceSuggestions, signed } = detectorSources(correlation?.config)

  const begin = (next: Open) => {
    // SAFETY: only elements of this page have the focus here.
    opener.current = document.activeElement as HTMLElement | null
    setDone(null)
    setOpen(next)
  }

  const close = () => setOpen(null)
  const goBack = () => (opener.current?.isConnected ? opener.current : null) ?? detailsOrTitle()

  const removePerson = async ({ operator_id: id, username }: OperatorInfo) => {
    setFailure(null)
    setDone(null)

    try {
      await deleteOperator(id)
    } catch (error) {
      const isLast = error instanceof Error && apiErrorCode(error) === "conflict_last_admin"

      setFailure({ id, text: isLast ? `${username} is the last local Admin and cannot be deleted. SSO accounts do not count.`
        : error instanceof Error && requestOutcomeUnknown(error) ? `Whether ${username} was deleted is not known. If the account is still in the list, try again.`
          : `${username} could not be deleted. Try again.` })
      await people.mutate()

      return
    }

    const left = rows?.filter((row) => row.token.created_by === username && works(row)) ?? []

    setDone(<>
      <p className="font-medium">{username} is deleted and signed out everywhere.</p>
      {left.length > 0 ? <p>{several(left.length, "token")} that {username} made still {left.length === 1 ? "works" : "work"}: <TokenNames rows={left} onSelect={select} /></p> : null}
      {rows ? null : <p>Whether tokens that {username} made still work is not known. Look at the list of tokens below.</p>}
    </>)
    select(null)
    // The row and the details are gone, and the next step stands in the notice. The sheet of a phone finds it by the ID.
    setDeleted(id)
    requestAnimationFrame(() => notice.current?.focus())
    await people.mutate()
  }

  const removeAccount = async ({ account_id: id }: SsoAccount) => {
    setFailure(null)

    try {
      await deleteSsoAccount(id)
    } catch (error) {
      // Shown only while the account that is read again is still there.
      setFailure({ id, text: error instanceof Error && requestOutcomeUnknown(error) ? "Whether the account was deleted is not known, because the answer got lost. It is not marked as deleted yet. If that stays so, try again."
        : "The account could not be deleted. Try again." })
    }

    await directory.mutate()
  }

  const word = q.toLowerCase()
  const has = (...texts: (string | null)[]) => texts.some((text) => text?.toLowerCase().includes(word))

  const shownPeople = sorted.filter(({ username, role, last_login_at: last, created_at: created, created_by: by }) => has(username, role, by)
    && (show !== "change" || role !== "viewer") && (show !== "idle" || isIdle(last, created, now)))

  const shownAccounts = accounts.filter(({ display_name: name, actor, issuer, subject, last_login_at: last, deleted_at: deleted }) => has(name, actor, issuer, subject)
    && (show === "" || deleted === null) && (show !== "idle" || isIdle(last, last, now)))

  const shownTokens = rows?.filter((row) => {
    const { name, scope, source, pop, created_by: by, created_at: created, last_used_at: used } = row.token

    return refusal === null && has(name, scope, source, pop, by) && (show === "" || works(row)) && (show !== "change" || scope !== "ingest") && (show !== "idle" || isIdle(used, created, now))
  })

  const person = sorted.find((one) => one.operator_id === selected)
  const account = accounts.find((one) => one.account_id === selected)
  const token = rows?.find((row) => row.token.token_id === selected)
  const errorOf = (id: string) => (failure?.id === id ? failure.text : null)

  const hasCreator = (by: string) => {
    if (by === "prefixdctl") return true

    if (!people.data || people.error || !directory.data || directory.error) return null

    return sorted.some(({ username }) => username === by) || accounts.some(({ actor, deleted_at: deleted }) => actor === by && deleted === null)
  }

  // An address with `tab=tokens` is a link to them.
  const isForTokens = useSearchParams().get("tab") === "tokens"
  const isReady = Boolean(people.data ?? people.error) && Boolean(rows) && !directory.isLoading
  const heading = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (isForTokens && isReady) heading.current?.scrollIntoView?.({ block: "start" })
  }, [isForTokens, isReady])

  const count = (kind: OperatorInfo["role"]) => sorted.filter(({ role }) => role === kind).length

  return (
    <WithDetails
      id={selected}
      onSelect={select}
      panel={selected === null ? null : (props) => (
        person ? <PersonPanel key={person.operator_id} {...props} person={person} isMe={operator?.id === person.operator_id} canManage={canManageIdentity} tokens={tokens} error={errorOf(person.operator_id)} onPassword={() => begin({ kind: "password", person })} onDelete={() => removePerson(person)} onSelect={select} />
          : account ? <DirectoryPanel key={account.account_id} {...props} account={account} isMe={operator?.id === account.account_id} tokens={tokens} error={errorOf(account.account_id)} onDelete={() => removeAccount(account)} onSelect={select} />
            : token ? <TokenPanel key={token.token.token_id} {...props} row={token} now={now} isOld={isOld} hasCreator={hasCreator(token.token.created_by)} onRotate={() => begin({ kind: "rotate", token: token.token })} onRevoke={() => begin({ kind: "revoke", token: token.token })} />
              : <UnloadedPanel {...props} name="account" id={selected} isMissing={!people.isLoading && !directory.isLoading && !list.isLoading} missing="It can have been deleted, or the link is for another controller." error={people.error ?? directory.error ?? list.error} onRetry={() => { void people.mutate(); void directory.mutate(); void list.mutate() }} />
      )}
    >
      <PageHeader {...TITLE} />
      <div ref={notice} role="status" tabIndex={-1} data-opens={deleted} className="grid gap-1 rounded-xl border bg-card px-4 py-3 text-pretty empty:hidden">{done}</div>
      {canManageIdentity ? <TokenNews rows={rows} hidden={rows?.filter((row) => row.warns && !shownTokens?.includes(row)).length ?? 0} receivedAt={list.receivedAt} now={now} isOld={isOld} onRetry={() => { void list.mutate() }} onSelect={select} /> : null}
      <Filters onClear={isFiltered ? clear : null}>
        <TextFilter key={cleared} isWide label="Search people and tokens" placeholder="Name, role, source or creator" value={q} onChange={(value, isStep) => change({ q: value }, isStep)} />
        <SelectFilter isWide label="Show" value={show} options={SHOW_OPTIONS} onChange={(value) => change({ show: value })} />
      </Filters>

      {refusal === null ? (
        <>
          <Block
            title="People"
            note={people.data && sorted.length > 0 ? listText.format(ROLES.flatMap(({ value, label }) => (count(value) > 0 ? [several(count(value), label.toLowerCase())] : []))) : null}
            action={canManageIdentity ? <Button variant="outline" size="sm" onClick={() => begin({ kind: "add" })}><Plus aria-hidden="true" />Add person</Button> : null}
          >
            {!canManageIdentity ? <p className="border-b px-4 py-3 text-pretty text-muted-foreground">Creating or deleting an account and setting a password need a signed-in Admin session. Without one, use <span className="font-mono text-[13px]">prefixdctl operators</span> on the host of the controller.</p> : null}
            {people.data && people.error ? <Stale what="accounts" onRetry={() => { void people.mutate() }} /> : null}
            {!people.data ? (people.error ? <ErrorState title="Unable to load operators" detail="Accounts are unchanged; this view could not be refreshed. Retry to reload." onRetry={() => { void people.mutate() }} /> : <LoadingRows label="Loading operators" />)
              : sorted.length === 0 ? <EmptyState title="No operators configured" description="Create an operator account to give someone access to this dashboard." />
                : shownPeople.length === 0 ? <EmptyState title="No person matches" description={show === "idle" && q === "" ? "Each account has a sign-in recorded in the last 30 days, or is newer than that." : undefined} />
                  : (
                    <Paged key={`${q} ${show}`} what="people" ids={shownPeople.map((one) => one.operator_id)}>
                      {(limit) => (
                        <>
                          <ColumnNames columns={PEOPLE_COLUMNS} names={["Name", "Role", canManageIdentity ? "Working tokens" : "", "Last sign-in"]} />
                          <ul aria-label="People">
                            {shownPeople.slice(0, limit).map(({ operator_id: id, username, role, last_login_at: last }) => {
                              const made = rows?.filter((row) => row.token.created_by === username)
                              const own = made?.filter(works).length
                              const ended = (made?.length ?? 0) - (own ?? 0)
                              const signIn = last ? <Ago at={last} /> : "None recorded"

                              return (
                                <ItemRow key={id} id={id} columns={PEOPLE_COLUMNS} isSelected={selected === id} onSelect={select} name={<Name>{username}</Name>} below={<span className="contents">{operator?.id === id ? "This is you" : null}</span>}>
                                  <span><span className="sr-only">Role: </span>{roleOf(role).label}</span>
                                  <span className="text-muted-foreground tabular-nums @max-2xl:hidden">{canManageIdentity ? <><span className="sr-only">Working tokens: </span>{own === undefined ? list.isLoading ? "…" : "Not known" : own === 0 ? ended > 0 ? `None, ${number(ended)} ended` : "None" : number(own)}</> : null}</span>
                                  <span className="text-muted-foreground @max-2xl:col-span-2 @max-2xl:text-[13px]"><span className="@2xl:sr-only">Last sign-in: </span>{signIn}</span>
                                </ItemRow>
                              )
                            })}
                          </ul>
                        </>
                      )}
                    </Paged>
                  )}
          </Block>

          {canManageIdentity ? <Directory query={directory} shown={shownAccounts} isForChanges={show === "change"} me={operator?.id} selected={selected} onSelect={select} /> : null}

          {canManageIdentity ? (
            <div ref={heading} className="scroll-mt-[calc(var(--bar)+1rem)]">
              <Block
                title="API tokens"
                note="For detectors and other programs"
                action={<Button variant="outline" size="sm" onClick={() => begin({ kind: "create" })}><Plus aria-hidden="true" />Create token</Button>}
              >
                {list.isLoading ? <LoadingRows label="Loading API tokens" />
                  : !shownTokens || !rows ? <ErrorState title="Unable to load API tokens" detail="Tokens keep working; this view could not be refreshed. Retry before creating or revoking one." onRetry={() => { void list.mutate() }} />
                    : rows.length === 0 ? <EmptyState title="No API tokens" description="Create one token per detector and per automation. A token is shown once, when it is created." />
                      : <TokenRows key={`${q} ${show}`} rows={shownTokens} isSearch={isFiltered} isIdleList={show === "idle" && q === ""} tokens={tokens} selected={selected} onSelect={select} />}
                {rows && rows.length > 0 || signed.length > 0 ? (
                  <p className="border-t px-4 py-3 text-pretty text-muted-foreground">
                    {rows && rows.length > 0 ? "Last use is approximate. No recorded use does not mean a token is unused. " : null}
                    {signed.length > 0 ? <>
                      {listText.formatToParts(signed.map(({ name }) => name)).map(({ type, value }, index) => (type === "element" ? <Link key={value} href={`/correlation?id=${encodeURIComponent(value)}`} className={cn("font-mono text-[13px]", LINK)}>{value}</Link> : <span key={index}>{value}</span>))}{" "}
                      {signed.length === 1 ? "has" : "have"} no token: each message is signed with a secret from the environment of the controller.
                    </> : null}
                  </p>
                ) : null}
              </Block>
            </div>
          ) : null}
        </>
      ) : <Card className="py-0"><Refusal onClear={clear}>{refusal}</Refusal></Card>}

      {open?.kind === "add" ? <AddPersonDialog onClose={close} finalFocus={goBack} refresh={() => { void people.mutate().catch(() => { /* The list says that it is old. */ }) }} onDone={async (name) => { close(); setDone(<p><span className="font-medium">{name}</span> can sign in now.</p>); await people.mutate().catch(() => { /* The list says that it is old. */ }) }} /> : null}
      {open?.kind === "password" ? <PasswordDialog person={open.person} isMe={operator?.id === open.person.operator_id} onClose={close} finalFocus={goBack} onDone={async (name) => { close(); setDone(<p>The password of <span className="font-medium">{name}</span> is changed, and every session of the account has ended.</p>) }} /> : null}
      {open?.kind === "create" || open?.kind === "rotate" ? (
        <IssueTokenDialog
          original={open.kind === "rotate" ? open.token : null}
          tokens={list.tokens ?? []}
          now={now}
          onClose={close}
          restoreFocus={goBack}
          sources={sourceSuggestions}
          bearerAdapters={bearerAdapters}
          refresh={() => { void list.mutate().catch(() => { /* The page says that the list is old. */ }) }}
        />
      ) : null}
      {open?.kind === "revoke" ? <RevokeTokenDialog token={open.token} onClose={close} onRevoked={async () => {
        // The button goes away with the right, soon after the dialog.
        opener.current = null
        await list.mutate().catch(() => { /* The page says that the list is old. */ })
      }} finalFocus={goBack} /> : null}
    </WithDetails>
  )
}

function ColumnNames({ columns, names }: { columns: string; names: string[] }) {
  return <div aria-hidden="true" className={cn("hidden gap-x-4 px-4 pt-2.5 pb-1 text-xs text-muted-foreground @2xl:grid", columns)}>{names.map((name) => <span key={name}>{name}</span>)}</div>
}

const Stale = ({ what, onRetry }: { what: string; onRetry: () => void }) => (
  <div className="border-b px-4"><StaleState title={`The ${what} could not be read again.`} readAt={null} onRetry={onRetry} /></div>
)

/** The first rows, and more of them on request. */
function Paged({ what, ids, children }: { what: string; ids: string[]; children: (limit: number) => ReactNode }) {
  const [limit, setLimit] = useState(PAGE)

  return (
    <div className="@container">
      {children(limit)}
      {ids.length > limit ? (
        <div className="flex min-h-13 flex-wrap items-center justify-between gap-x-6 gap-y-2 border-t px-4 py-2 text-muted-foreground">
          <p>The first {number(limit)} of {number(ids.length)} {what}.</p>
          <Button variant="outline" size="sm" aria-label={`Show more ${what}`} onClick={() => {
            setLimit(limit + PAGE * 4)
            requestAnimationFrame(() => elementOf(ids[limit])?.focus({ preventScroll: true }))
          }}>Show more</Button>
        </div>
      ) : null}
    </div>
  )
}

/** The names, each opening its details. */
function TokenNames({ rows, onSelect }: { rows: TokenRow[]; onSelect: (id: string) => void }) {
  const shown = rows.slice(0, 5)

  return (
    <>
      {shown.map(({ token: { token_id: id, name } }, index) => <span key={id}>{index > 0 ? ", " : ""}<button type="button" data-opens={id} onClick={() => onSelect(id)} className={cn("font-mono text-[13px] wrap-anywhere", LINK)}>{name}</button></span>)}
      {rows.length > shown.length ? ` and ${number(rows.length - shown.length)} more` : ""}
    </>
  )
}

interface TokenNewsProps {
  rows: TokenRow[] | undefined
  /** How many of those that need attention the filters hide. */
  hidden: number
  receivedAt: number | undefined
  now: number
  isOld: boolean
  onRetry: () => void
  onSelect: (id: string) => void
}

/** Which tokens need somebody. Counted before the filters, so they cannot hide it. Always there, so that a screen reader hears what comes later. */
function TokenNews({ rows = [], hidden, receivedAt, now, isOld, onRetry, onSelect }: TokenNewsProps) {
  const { formatTime } = useTimeFormat()
  const warnings = rows.filter((row) => row.warns)
  const urgent = warnings.filter(isUrgent)
  const soon = warnings.filter((row) => row.state === "soon")
  const others = warnings.filter((row) => row.state !== "soon" && !isUrgent(row))

  const line = (some: TokenRow[], tone: Tone, words: string) => (some.length > 0 ? (
    <p className="flex gap-2.5"><StatusIcon tone={tone} className="mt-0.5" /><span className="min-w-0"><TokenNames rows={some} onSelect={onSelect} /> {words}</span></p>
  ) : null)

  return (
    <div role="status" aria-label="Tokens that need attention" className="grid gap-2.5 rounded-xl border bg-card px-4 py-3.5 text-pretty empty:hidden">
      {isOld ? (
        <div className="flex gap-2.5">
          <StatusIcon tone="warn" className="mt-0.5" />
          <div>
            <p className="font-medium">This token list is stale. It could not be refreshed.</p>
            <p className="text-muted-foreground">Last received {receivedAt ? formatTime(receivedAt, now) : MISSING}. Tokens may have been used, created or revoked since, so a missing warning does not mean all is well.</p>
            <Button variant="outline" size="sm" className="mt-2" onClick={onRetry}>Retry</Button>
          </div>
        </div>
      ) : null}
      {warnings.length > 0 ? <p className="font-medium">{several(warnings.length, "token")} {warnings.length === 1 ? "needs" : "need"} attention</p> : null}
      {line(urgent, "bad", `expired, but ${urgent.length === 1 ? "was" : "were"} used in the last 14 days. This is a possible detector outage, not proof of lost events: check that the detector can still deliver.`)}
      {line(soon, "warn", `${soon.length === 1 ? "expires" : "expire"} within 14 days.`)}
      {line(others, "warn", `${others.length === 1 ? "has" : "have"} expired recently.`)}
      {hidden > 0 ? <p className="text-muted-foreground">{hidden === warnings.length ? (hidden === 1 ? "It is" : "They are") : `${several(hidden, "token")} of these ${hidden === 1 ? "is" : "are"}`} not in the list below, because of the filters.</p> : null}
    </div>
  )
}

interface TokenRowsProps {
  rows: TokenRow[]
  isSearch: boolean
  isIdleList: boolean
  tokens: Tokens
  selected: string | null
  onSelect: (id: string) => void
}

/** Revoked tokens can do nothing, so they wait behind a button until somebody looks for one. */
function TokenRows({ rows: all, isSearch, isIdleList, tokens: { now, isOld }, selected, onSelect }: TokenRowsProps) {
  const [showsRevoked, setShowsRevoked] = useState(false)
  const revoked = all.filter(({ state }) => state === "revoked").length
  const rows = isSearch || showsRevoked ? all : all.slice(0, all.length - revoked)

  return (
    <>
      {all.length === 0 ? <EmptyState title="No token matches" description={isIdleList ? "Each working token has a use recorded in the last 30 days, or is newer than that." : undefined} /> : rows.length === 0 ? <EmptyState title="No token works any more" description="All of them are revoked." /> : (
        <Paged what="tokens" ids={rows.map(({ token }) => token.token_id)}>
          {(limit) => (
            <>
              <ColumnNames columns={TOKEN_COLUMNS} names={["Token", "Made by", "Last use", "State"]} />
              <ul aria-label="API tokens">
                {rows.slice(0, limit).map((row) => {
                  const { token: { token_id: id, name, created_by: by, last_used_at: used } } = row
                  const { tone, words } = stateOf(row, now, isOld)

                  return (
                    <ItemRow key={id} id={id} columns={TOKEN_COLUMNS} isSelected={selected === id} onSelect={onSelect} name={<Name className="font-mono text-[13px]">{name}</Name>} below={<Name>{tokenWords(row.token)}</Name>}>
                      <span className={cn("flex items-center gap-2 @2xl:order-3", tone === "bad" ? "font-medium text-destructive" : tone === "warn" ? "font-medium text-warning" : tone === "muted" && "text-muted-foreground")}><StatusDot tone={tone} /><span className="sr-only">State: </span>{words}</span>
                      <span className="min-w-0 @max-2xl:hidden @2xl:order-1"><span className="sr-only">Made by: </span><Name>{by}</Name></span>
                      <span className="text-muted-foreground @max-2xl:col-span-2 @max-2xl:text-[13px] @2xl:order-2"><span className="@2xl:sr-only">Last use: </span>{used ? <Ago at={used} /> : "None recorded"}</span>
                    </ItemRow>
                  )
                })}
              </ul>
            </>
          )}
        </Paged>
      )}
      {revoked > 0 && !isSearch ? <div className="border-t px-4 py-2"><button type="button" aria-expanded={showsRevoked} onClick={() => setShowsRevoked(!showsRevoked)} className="rounded-sm py-1 text-muted-foreground hover:text-foreground">{showsRevoked ? "Hide" : "Show"} {several(revoked, "revoked token")}</button></div> : null}
    </>
  )
}

interface DirectoryProps {
  query: ReturnType<typeof useSsoAccounts>
  shown: SsoAccount[]
  /** Only who can change rules is asked for, and nobody knows that of these accounts. */
  isForChanges: boolean
  me: string | undefined
  selected: string | null
  onSelect: (id: string) => void
}

/** Directory accounts and their permanent audit IDs. Without SSO they are hidden, unless some from an earlier setup are left. */
function Directory({ query: { data: accounts, error, mutate }, shown, isForChanges, me, selected, onSelect }: DirectoryProps) {
  const { data: health } = useHealth()

  if (!health?.oidc_enabled && !accounts?.length) return null

  return (
    <Block title="Directory accounts" note="People who signed in with SSO; each sign-in brings the role" action={null}>
      {accounts && error ? <Stale what="directory accounts" onRetry={() => { void mutate() }} /> : null}
      {isForChanges && shown.length > 0 ? <p className="border-b px-4 py-3 text-pretty text-muted-foreground">Whether these people can change rules is not known here, because the directory gives the role with each sign-in.</p> : null}
      {!accounts ? (error ? <ErrorState title="Unable to load directory accounts" detail="Accounts are unchanged; this view could not be refreshed. Retry to reload." onRetry={() => { void mutate() }} /> : <LoadingRows label="Loading directory accounts" />)
        : accounts.length === 0 ? <EmptyState title="No directory accounts" description="An account appears here the first time someone signs in with SSO." />
          : shown.length === 0 ? <EmptyState title="No directory account matches" />
            : (
              <Paged what="directory accounts" ids={shown.map((one) => one.account_id)}>
                {(limit) => (
                  <>
                    <ColumnNames columns={PEOPLE_COLUMNS} names={["Name", "Audit ID", "State", "Last sign-in"]} />
                    <ul aria-label="Directory accounts">
                      {shown.slice(0, limit).map(({ account_id: id, actor, display_name: name, subject, last_login_at: last, deleted_at: deleted }) => (
                        <ItemRow key={id} id={id} columns={PEOPLE_COLUMNS} isSelected={selected === id} onSelect={onSelect} name={<Name>{name ?? subject}</Name>} below={<span className="contents">{me === id ? "This is you" : null}</span>}>
                          <span className={cn("@2xl:order-2", deleted && "text-muted-foreground")}><span className="sr-only">State: </span>{deleted ? "Deleted" : "Active"}</span>
                          <span className="min-w-0 @max-2xl:col-span-2 @2xl:order-1"><span className="sr-only">Audit ID: </span><Name className="font-mono text-xs text-muted-foreground">{actor}</Name></span>
                          <span className="text-muted-foreground @max-2xl:hidden @2xl:order-3"><span className="sr-only">Last sign-in: </span><Ago at={last} /></span>
                        </ItemRow>
                      ))}
                    </ul>
                  </>
                )}
              </Paged>
            )}
    </Block>
  )
}
