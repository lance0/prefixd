"use client"

import { useDeferredValue, useMemo, useState, type CSSProperties } from "react"
import { useRouter } from "next/navigation"
import { WithDetails, type PanelProps } from "@/components/dashboard/details"
import { LiveView } from "@/components/dashboard/overview/live-view"
import { OverviewView } from "@/components/dashboard/overview/overview-view"
import { Needs, type Selection } from "@/components/dashboard/overview/parts"
import { attackHref, AttackPanel, RulePanel, useRuleKeys } from "@/components/dashboard/rule-details"
import { useView, type View } from "@/components/dashboard/view-switch"
import { WithdrawProvider } from "@/components/dashboard/withdraw-provider"
import { Skeleton } from "@/components/ui/skeleton"
import { useOverview, type Need, type OverviewData } from "@/hooks/use-overview"
import { attackKey, slotColor, type Attack } from "@/lib/attack-rates"
import type { RuleRow } from "@/lib/rule-row"

/** What the panel shows: a rule, or an attack that has none. */
interface Subject {
  id: string
  /** Address and kind of attack, to find it again under another ID. */
  key: string
  address: string
  vector: string
  rule: RuleRow | null
  attack: Attack | null
  need: Need | null
}

function subjectOf(id: string, { rules, ended, needs, attacks, attackOf, ruleOf }: OverviewData): Subject | null {
  const need = needs.find((one) => one.id === id) ?? null
  const rule = need ? need.rule : rules.find((row) => row.id === id) ?? ended.find((row) => row.id === id) ?? null
  const attack = attacks.find(({ key }) => key === id)
  const found = rule ? { address: rule.mitigation.victim_ip, vector: rule.mitigation.vector, pop: rule.mitigation.pop } : need ?? attack

  if (!found) return null
  const { address, vector, pop } = found
  const place = { victim_ip: address, vector, pop }
  const key = attackKey(place)

  return { id, key, address, vector, need, attack: rule ? attackOf(rule.mitigation) : attack ?? attacks.find((one) => one.key === key) ?? null, rule: rule ?? (need ? null : ruleOf({ key })) }
}

/**
 * The subject of the ID while it is listed. After that it is the rule that the
 * attack got in the meantime, or else what was shown last, so that nothing that
 * a person is reading goes away.
 */
function useSubject(id: string | null, data: OverviewData): Subject | null {
  const [last, setLast] = useState<Subject | null>(null)

  if (id === null) return null
  const found = subjectOf(id, data)

  if (!found) {
    if (last?.id !== id) return null

    return { ...last, need: null, rule: last.rule ?? data.ruleOf(last), attack: data.attacks.find(({ key }) => key === last.key) ?? last.attack }
  }

  if (last?.id !== id || last.rule !== found.rule || last.attack !== found.attack || last.need?.id !== found.need?.id) setLast(found)

  return found
}

/** The outline of the page. */
function Loading({ view }: { view: View }) {
  const card = "h-[111px]"

  return (
    <div aria-hidden="true" className="grid gap-4">
      {view === "live" ? <Skeleton className="h-83" /> : null}
      <div className="grid grid-cols-2 gap-3 md:gap-4 @max-3xs:grid-cols-1 @2xl:grid-cols-4"><Skeleton className={card} /><Skeleton className={card} /><Skeleton className={card} /><Skeleton className={card} /></div>
      {view === "live" ? null : <Skeleton className="h-88" />}
      <Skeleton className="h-74" />
    </div>
  )
}

function Content() {
  const view = useView()
  const data = useOverview()
  // The large parts are drawn in small steps, so that new data never holds up a key or a click.
  const deferred = useDeferredValue(data)
  const later = deferred.isSettled ? deferred : data
  const router = useRouter()
  const [selected, setSelected] = useState<string | null>(null)
  const subject = useSubject(selected, data)
  const onRuleKey = useRuleKeys(subject?.rule)
  const selection = useMemo((): Selection => ({ id: selected, select: setSelected }), [selected])

  // SAFETY: React passes custom properties on, but its types do not know them.
  const color = { "--attack": subject?.attack ? slotColor(data.slotOf(subject.attack)) : undefined } as CSSProperties

  const panel = subject && ((props: PanelProps) => (
    <div className="contents" style={color}>
      {subject.rule
        ? <RulePanel key={subject.rule.id} row={subject.rule} attack={subject.attack} {...props} />
        : <AttackPanel key={subject.id} address={subject.address} vector={subject.vector} service={data.namesOf(subject.address)?.service ?? null} attack={subject.attack} need={subject.need} isRuleDue={data.due.has(subject.key)} {...props} />}
    </div>
  ))

  return (
    <WithDetails
      data-shows-rules
      id={selected}
      onSelect={setSelected}
      panel={panel}
      onOpenPage={() => { if (subject) router.push(subject.rule ? `/mitigations/${subject.rule.id}` : attackHref(subject.address, subject.need)) }}
      onOtherKey={onRuleKey}
      isWide={view === "live"}
      className="pt-5"
    >
      <div>
        <h1 tabIndex={-1} className="min-h-7 text-xl font-semibold tracking-tight text-balance">{data.title}</h1>
        {data.titleNote ? <p className="mt-1 text-pretty text-muted-foreground">{data.titleNote}</p> : null}
      </div>
      {data.isSettled ? (
        <>
          <Needs data={data} selection={selection} />
          {view === "live" ? <LiveView data={later} selection={selection} /> : <OverviewView data={later} selection={selection} />}
        </>
      ) : <Loading view={view} />}
    </WithDetails>
  )
}

/** The first page, as the Overview or as the Live view. Both show the same data and open the same details. */
export function MainPage() {
  return <WithdrawProvider><Content /></WithdrawProvider>
}
