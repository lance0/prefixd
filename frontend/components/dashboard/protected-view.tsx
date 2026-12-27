"use client"

import { useMemo, useRef, useState, type ReactNode } from "react"
import Link from "next/link"
import { Plus } from "lucide-react"
import { ConfirmRemoval } from "@/components/dashboard/confirm-removal"
import { EditorDialog, TextField } from "@/components/dashboard/correlation/editor-dialog"
import { Answer, AnswerLinks, mainContent, OldAnswer, Statement } from "@/components/dashboard/details"
import { Filters, Refusal, TextFilter } from "@/components/dashboard/list"
import { useNowView } from "@/components/dashboard/now-provider"
import { PageHeader } from "@/components/dashboard/page-header"
import { useProtectionLossConfirmation } from "@/components/dashboard/protection-loss-dialog"
import { Ago, StatusIcon } from "@/components/dashboard/rule-parts"
import { EmptyState, ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { useSafelist } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { addSafelist, apiErrorMessage, getSafelistFresh, removeSafelist, requestOutcomeUnknown, type Mitigation, type SafelistEntry } from "@/lib/api"
import { controllerNow } from "@/lib/controller-clock"
import { parseNetwork, widthOf, withoutMapping, type Network } from "@/lib/destination"
import { effectsOf, protectionOf } from "@/lib/safelist"
import { actionWords, ruleAddress } from "@/lib/rule-row"
import { cn } from "@/lib/utils"

const TITLE = { title: "Protected addresses", note: "Addresses that must never get a rule, such as routers and other parts of the network itself. In the API and the files this is the safelist." }
const FILTERS = ["q"] as const
const NO_ENTRIES: SafelistEntry[] = []
const COLUMNS = "@2xl:grid-cols-[minmax(0,1.2fr)_minmax(0,1.6fr)_minmax(0,1fr)_7rem]"
const LINK = "rounded-sm py-0.5 underline underline-offset-4"
const MONO = "font-mono text-[0.8125rem]"

const number = (value: number) => value.toLocaleString("en-US")
const rulesWords = (count: number) => `${number(count)} live ${count === 1 ? "rule" : "rules"}`

interface Saved {
  prefix: string
  withdrawn: string[]
  warning?: string
}

/** What came of a new entry. It stands there before the list was read again, which can take long. */
function SavedNotice({ saved: { prefix, withdrawn, warning } }: { saved: Saved }) {
  const isWarning = warning !== undefined

  return (
    <div role={isWarning ? "alert" : "status"} className={cn("space-y-1 rounded-xl border px-4 py-3 text-pretty", isWarning ? "border-warning/40 bg-warning/10" : "bg-card")}>
      <p className="font-medium">{isWarning ? <><span className={MONO}>{prefix}</span> is protected now, but some rules for it can still be there.</> : <><span className={MONO}>{prefix}</span> is protected now.</>}</p>
      {isWarning ? <p className="wrap-anywhere">{warning}</p> : null}
      {withdrawn.length > 0 ? <p>{withdrawn.length === 1 ? "This rule was" : "These rules were"} withdrawn: {withdrawn.map((id, index) => <span key={id}>{index > 0 ? ", " : ""}<Link href={`/mitigations/${id}`} className={`font-mono text-xs wrap-anywhere ${LINK}`}>{id}</Link></span>)}</p> : null}
      <p className="text-muted-foreground">Blackholes and rules for networks are withdrawn. A scrubber diversion only starts to end now; <Link href="/scrubbers" className={LINK}>Scrubbers</Link> shows when it is gone. Other rules for a single address stay until they end.</p>
      {isWarning ? <p><Link href="/mitigations?status=all" className={LINK}>Look at all rules</Link></p> : null}
    </div>
  )
}

function RuleLinks({ rules }: { rules: Mitigation[] }) {
  return (
    <ul className="mt-0.5">
      {rules.slice(0, 3).map((rule) => <li key={rule.mitigation_id}><Link href={`/mitigations/${rule.mitigation_id}`} target="_blank" className={`${MONO} wrap-anywhere ${LINK}`}>{ruleAddress(rule)}<span className="sr-only"> (opens in a new tab)</span></Link> <span className="text-muted-foreground">{actionWords(rule)}</span></li>)}
      {rules.length > 3 ? <li className="text-muted-foreground">and {number(rules.length - 3)} more</li> : null}
    </ul>
  )
}

/** What the new entry does, as far as the last read of the rules says. */
function Consequences({ network, existing }: { network: Network; existing: SafelistEntry | undefined }) {
  const { rules, status, context: { speakerEvidence: { controllerPop } } } = useNowView()
  const isKnown = status === "current" && controllerPop !== null && controllerPop !== undefined
  const { ended, staying, elsewhere } = isKnown ? effectsOf(network, rules.map(({ mitigation }) => mitigation), controllerPop, controllerNow()) : { ended: [], staying: [], elsewhere: [] }

  return (
    <div role="status" className="space-y-2.5 rounded-lg border bg-muted/40 px-3 py-2.5 text-pretty">
      <p className="font-medium">When you save this</p>
      {existing ? <p>It is protected already. Who, when and the reason are replaced.</p> : null}
      <p>From then on there is no new rule for it, at every location that shares this database.</p>
      <p>This also ends the open attacks on it at every location, which Reports lists. Their traffic can go on. Removing the entry later does not open them again.</p>
      {!isKnown ? <p className="text-warning">How many live rules are withdrawn is not known, because the rules could not be read. Overlapping blackholes, rules for networks and scrubber diversions are.</p> : ended.length === 0 ? <p>No live rule here is withdrawn.</p> : (
        <div><p className="font-medium text-warning">{rulesWords(ended.length)} here {ended.length === 1 ? "is" : "are"} withdrawn:</p><RuleLinks rules={ended} /></div>
      )}
      {staying.length > 0 ? <div><p>{rulesWords(staying.length)} {staying.length === 1 ? "stays" : "stay"} until {staying.length === 1 ? "it ends" : "they end"}, because only blackholes, rules for networks and scrubber diversions are withdrawn. Withdraw {staying.length === 1 ? "it" : "them"} by hand if {staying.length === 1 ? "it" : "they"} must go now:</p><RuleLinks rules={staying} /></div> : null}
      {elsewhere.length > 0 ? <p className="text-muted-foreground">{rulesWords(elsewhere.length)} for it {elsewhere.length === 1 ? "is" : "are"} at other locations. Their own controllers look after them.</p> : null}
    </div>
  )
}

interface AddDialogProps {
  prefix: string
  entries: SafelistEntry[]
  busy: boolean
  /** Why the controller did not take it. */
  refused: string | null
  onSave: (prefix: string, reason: string) => Promise<boolean>
  onChange: () => void
  onClose: () => void
  finalFocus: () => HTMLElement | null
}

const PATTERNS = [[/reason/i, "reason"], [/./, "prefix"]] as const

function AddDialog({ prefix: initial, entries, busy, refused, onSave, onChange, onClose, finalFocus }: AddDialogProps) {
  const [prefix, setPrefix] = useState(initial)
  const [reason, setReason] = useState("")
  const network = useMemo(() => parseNetwork(prefix), [prefix])
  const isEmpty = prefix.trim() === ""
  const existing = entries.find((entry) => entry.prefix === prefix.trim())

  return (
    <EditorDialog
      title="Protect an address"
      draft={{ prefix: prefix.trim(), reason: reason.trim() }}
      typed={`${prefix}\n${reason}`}
      errors={!isEmpty && !network ? ["Enter an address or a prefix, such as 192.0.2.1 or 192.0.2.0/24."] : []}
      needed={isEmpty ? ["an address"] : []}
      patterns={PATTERNS}
      saveLabel="Protect it"
      busy={busy} saveBlocked={false} notice={null} onChange={onChange}
      alerts={() => (refused === null ? null : <p role="alert" className="text-destructive wrap-anywhere">{refused}</p>)}
      onSave={(draft) => onSave(draft.prefix, draft.reason)}
      onClose={onClose}
      finalFocus={finalFocus}
    >
      {(errorOf) => (
        <>
          <TextField label="Address or prefix" mono value={prefix} onChange={setPrefix} error={errorOf("prefix")} />
          <TextField label="Reason (optional)" value={reason} onChange={setReason} error={errorOf("reason")} help="Tells others later why it is here." />
          {network ? <Consequences network={network} existing={existing} /> : null}
        </>
      )}
    </EditorDialog>
  )
}

function RemoveButton({ entry, entries, onRemove }: { entry: SafelistEntry; entries: SafelistEntry[]; onRemove: (prefix: string) => Promise<void> }) {
  const network = parseNetwork(entry.prefix)
  const rest = network ? protectionOf(entries.filter((other) => other !== entry), network) : null

  return (
    <ConfirmRemoval
      trigger={<Button variant="ghost" size="sm" aria-label={`Remove ${entry.prefix}`} className="-mr-2 text-muted-foreground">Remove</Button>}
      title={`Stop protecting ${entry.prefix}?`}
      action="Stop protecting"
      onConfirm={() => onRemove(entry.prefix)}
    >
      {rest?.kind === "all" ? <>It stays protected, because <span className={MONO}>{rest.entries[0].prefix}</span> {rest.isTogether ? `and ${number(rest.entries.length - 1)} more together have` : "has"} it too.</>
        : <>The next report about {network && network.length === widthOf(network) ? "it" : "an address in it"} can make a rule again, and people can add one{rest?.kind === "part" ? <>. Only <span className={MONO}>{rest.entries[0].prefix}</span>{rest.entries.length > 1 ? ` and ${number(rest.entries.length - 1)} more` : ""} in it {rest.entries.length > 1 ? "stay" : "stays"} protected</> : null}. Nothing else changes now.</>}
      {entry.added_by === "config" ? <> It came from <span className={MONO}>prefixd.yaml</span>. Remove it there too, or the next start of the controller can add it again.</> : null}
    </ConfirmRemoval>
  )
}

function RemovalNotice({ prefix, error }: { prefix: string; error: Error | null }) {
  const name = <span className={MONO}>{prefix}</span>

  if (!error) return <p role="status">{name} is no longer an entry.</p>

  return <p role="alert" className="text-pretty text-destructive">{name} could not be removed. {apiErrorMessage(error)}</p>
}

type ListCheck =
  | { kind: "loading" }
  | { kind: "present"; prefix: string }
  | { kind: "absent" }
  | { kind: "unreadable" }

interface UnknownChange {
  prefix: string
  action: "add" | "remove"
  check: ListCheck
}

/** Compare stored and requested networks by family, bits and length. */
function sameNetwork(left: string, right: string) {
  const a = parseNetwork(left)
  const b = parseNetwork(right)

  if (!a || !b) return false

  const mappedA = withoutMapping(a)
  const mappedB = withoutMapping(b)

  return mappedA.ipv6 === mappedB.ipv6 && mappedA.bits === mappedB.bits && mappedA.length === mappedB.length
}

/** A write whose answer was lost: the list decides whether the entry is there now. */
function UnknownNotice({ change }: { change: UnknownChange }) {
  const nameOf = (prefix: string) => <span className={MONO}>{prefix}</span>
  const lost = "The controller's answer to the change got lost."

  if (change.check.kind === "present") {
    return (
      <p role="alert" className="text-pretty text-destructive">
        {nameOf(change.check.prefix)} is in the list. {lost}
        {change.action === "add" ? <> Rules it covers are withdrawn within the next check, about 30 seconds; look at the <Link href="/mitigations?status=active" className={LINK}>active rules</Link>.</> : null}
      </p>
    )
  }
  const name = nameOf(change.prefix)

  if (change.check.kind === "absent") return <p role="alert" className="text-pretty text-destructive">{name} is not in the list. {lost}</p>
  if (change.check.kind === "loading") return <p role="alert" className="text-pretty text-destructive">{lost} Reading the list again to see whether {name} is there.</p>

  return <p role="alert" className="text-pretty text-destructive">{lost} The list could not be read again, so whether {name} is there is not known.</p>
}

/** Whether what was asked for is protected, and by which entry. */
function ProtectionAnswer({ isOld, text, asked, entries, onAdd }: { isOld: boolean; text: string; asked: Network; entries: SafelistEntry[]; onAdd: ReactNode }) {
  const { kind, entries: found, isTogether } = protectionOf(entries, asked)
  const address = <span className={`${MONO} wrap-anywhere`}>{text}</span>

  return (
    <>
      {kind === "all" ? <Statement icon={<StatusIcon tone="ok" className="mt-0.5" />} lead={<>{address} is a protected address</>} rest={<>By <span className={`${MONO} whitespace-nowrap`}>{found[0].prefix}</span>{found[0].reason && !isTogether ? `, ${found[0].reason}` : ""}{found.length > 1 ? `${isTogether ? "" : ","} and ${number(found.length - 1)} more${isTogether ? " together" : ""}` : ""}. It gets no new rule.</>} />
        : kind === "part" ? <Statement icon={<StatusIcon tone="warn" className="mt-0.5" />} lead={<>Only a part of {address} is protected</>} rest={`There is no new rule for all of it. The addresses outside of ${found.length === 1 ? "this entry" : `these ${number(found.length)} entries`} can get rules.`} />
          : <Statement icon={<StatusIcon tone="muted" className="mt-0.5" />} lead={<>{address} is not a protected address</>} rest="If it belongs to a customer, a report about it can make a rule." />}
      {isOld ? <OldAnswer /> : null}
      <AnswerLinks>
        {kind === "all" ? null : onAdd}
        <Link href={`/inventory?q=${encodeURIComponent(text)}`} className={LINK}>Whose is it?</Link>
      </AnswerLinks>
    </>
  )
}

function Entries({ entries, all, onRemove }: { entries: SafelistEntry[]; all: SafelistEntry[]; onRemove: ((prefix: string) => Promise<void>) | null }) {
  return (
    <div className="@container">
      <div aria-hidden="true" className={cn("hidden gap-x-4 px-4 pt-2.5 pb-1 text-xs text-muted-foreground @2xl:grid", COLUMNS)}>
        <span>Address or prefix</span><span>Reason</span><span>Added</span><span />
      </div>
      <ul aria-label="Protected addresses">
        {entries.map((entry) => (
          <li key={entry.prefix} className={cn("grid min-h-14 grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 border-t px-4 py-2.5 @max-3xs:grid-cols-1 @max-3xs:px-2.5 first:border-t-0", COLUMNS)}>
            <span className={`${MONO} font-medium wrap-anywhere`}>{entry.prefix}</span>
            <span className="text-pretty wrap-anywhere @max-2xl:order-3">{entry.reason || <span className="text-muted-foreground">No reason given</span>}</span>
            <span className="min-w-0 text-[0.8125rem] text-muted-foreground @max-2xl:order-4 @max-2xl:col-span-full"><Ago at={entry.added_at} /> <span className="wrap-anywhere">by {entry.added_by === "config" ? "the configuration" : entry.added_by}</span></span>
            <span className="justify-self-end @max-2xl:order-2 @max-3xs:order-5">{onRemove ? <RemoveButton entry={entry} entries={all} onRemove={onRemove} /> : null}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

/** What must never get a rule: whether an address is among it, the entries, adding and removing them. */
export function ProtectedView() {
  const { data, error, isOld, mutate, put } = useSafelist()
  const { canManageSafelist } = usePermissions()
  const { values: { q }, refusal, change, clear, cleared, isFiltered } = useUrlFilters(FILTERS)
  const protection = useProtectionLossConfirmation()
  const [adding, setAdding] = useState<string | null>(null)
  const [isSaving, setIsSaving] = useState(false)
  const [saved, setSaved] = useState<Saved | null>(null)
  const [refused, setRefused] = useState<string | null>(null)
  const [removal, setRemoval] = useState<{ prefix: string; error: Error | null } | null>(null)
  const [unknown, setUnknown] = useState<UnknownChange | null>(null)
  const from = useRef<HTMLElement | null>(null)
  const entries = data ?? NO_ENTRIES
  const asked = useMemo(() => parseNetwork(q), [q])
  const word = q.toLowerCase()
  const shown = asked ? protectionOf(entries, asked).entries : entries.filter(({ prefix, reason, added_by: by }) => `${prefix}\n${reason ?? ""}\n${by}`.toLowerCase().includes(word))

  const add = (prefix: string) => (event: { currentTarget: HTMLElement }) => {
    from.current = event.currentTarget
    setAdding(prefix)
  }

  const checkList = (prefix: string, action: UnknownChange["action"]) => {
    setSaved(null)
    setRemoval(null)
    setUnknown({ prefix, action, check: { kind: "loading" } })
    void getSafelistFresh().then(
      (entries) => {
        void put(entries)
        const found = entries.find((entry) => sameNetwork(entry.prefix, prefix))
        setUnknown((current) => current && current.prefix === prefix && current.action === action
          ? { ...current, check: found ? { kind: "present", prefix: found.prefix } : { kind: "absent" } }
          : current)
      },
      () => setUnknown((current) => current && current.prefix === prefix && current.action === action
        ? { ...current, check: { kind: "unreadable" } }
        : current),
    )
  }

  const save = async (prefix: string, reason: string) => {
    setIsSaving(true)
    setRefused(null)
    setSaved(null)
    setRemoval(null)
    setUnknown(null)

    try {
      await protection.run({
        action: (confirmProtectionLoss) => addSafelist(prefix, reason, confirmProtectionLoss !== undefined ? { confirmProtectionLoss } : undefined),
        confirmLabel: "Confirm add",
        onResult: (result) => {
          // The answer stands there before the list is read again, which can stall.
          setSaved({ prefix, withdrawn: result.withdrawn_mitigation_ids, warning: result.withdrawal_error })
          setAdding(null)
          void mutate().catch(() => {})
        },
        // It can also come after the question whether to lose the protection.
        onError: (problem) => {
          if (requestOutcomeUnknown(problem)) {
            setRefused(null)
            setAdding(null)
            checkList(prefix, "add")
          } else {
            setRefused(apiErrorMessage(problem))
          }
        },
      })

      return true
    } finally {
      setIsSaving(false)
    }
  }

  const remove = async (prefix: string) => {
    setSaved(null)
    setUnknown(null)

    try {
      await removeSafelist(prefix)
      setRemoval({ prefix, error: null })
      void mutate().catch(() => {})
    } catch (error_) {
      const error = error_ instanceof Error ? error_ : new Error(String(error_))

      if (requestOutcomeUnknown(error)) {
        checkList(prefix, "remove")
      } else {
        setRemoval({ prefix, error })
        void mutate().catch(() => {})
      }
    }
  }

  const retry = () => { void mutate() }

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
      <PageHeader {...TITLE} actions={canManageSafelist ? <Button variant="outline" onClick={add("")}><Plus aria-hidden="true" />Protect an address</Button> : null} />
      {adding === null ? null : <AddDialog prefix={adding} entries={isOld ? NO_ENTRIES : entries} busy={isSaving || protection.busy} refused={refused} onSave={save} onChange={() => setRefused(null)} onClose={() => setAdding(null)} finalFocus={() => (from.current?.isConnected ? from.current : mainContent())} />}
      {protection.dialog}
      {saved ? <SavedNotice saved={saved} /> : null}
      {unknown ? <UnknownNotice change={unknown} /> : null}
      {removal ? <RemovalNotice {...removal} /> : null}
      {data && isOld ? <StaleState title="The protected addresses could not be read again." readAt={null} onRetry={retry} /> : null}
      {data ? (
        <>
          <Filters onClear={isFiltered ? clear : null}>
            <TextFilter key={cleared} isWide label="Search protected addresses" placeholder="Is 192.0.2.1 protected?" value={q} onChange={(value, isStep) => change({ q: value }, isStep)} />
          </Filters>
          <Answer>{asked ? <ProtectionAnswer isOld={isOld} text={q} asked={asked} entries={entries} onAdd={canManageSafelist ? <button type="button" onClick={add(q)} className={LINK}>Protect it</button> : null} /> : null}</Answer>
        </>
      ) : null}
      {data && refusal !== null ? <Card className="py-0"><Refusal onClear={clear}>{refusal}</Refusal></Card> : asked && data && shown.length === 0 ? null : (
        <Card className="gap-0 py-0">
          {!data ? (error ? <ErrorState title="The protected addresses could not be loaded" detail={apiErrorMessage(error, "They stay in force. This page just can't show them.")} onRetry={retry} /> : <LoadingRows label="Loading the protected addresses" />) : (
            <>
              <div className="flex min-h-12 items-center border-b px-4 py-2"><p>{isFiltered ? `${number(shown.length)} of ` : ""}{number(entries.length)} {entries.length === 1 ? "entry" : "entries"}</p></div>
              {entries.length === 0 ? <EmptyState title="No address is protected" description="Every address of a customer can get a rule. Add at least the loopbacks and link addresses of the routers." />
                : shown.length === 0 ? <EmptyState title="No entry matches" description="The search looks at prefixes, reasons and who added them." />
                  : <Entries entries={shown} all={entries} onRemove={canManageSafelist && !isOld ? remove : null} />}
              <p className="border-t px-4 py-3 text-pretty text-muted-foreground">They count at every location that shares this database. {canManageSafelist ? "" : "An admin can change them."}</p>
            </>
          )}
        </Card>
      )}
    </div>
  )
}
