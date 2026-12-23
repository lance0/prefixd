"use client"

import { useDeferredValue, useEffect, useEffectEvent, useMemo, useRef, useState, type CSSProperties } from "react"
import { useRouter } from "next/navigation"
import { LiveView } from "@/components/dashboard/overview/live-view"
import { OverviewView } from "@/components/dashboard/overview/overview-view"
import { Needs, type Selection } from "@/components/dashboard/overview/parts"
import { attackHref, AttackPanel, RulePanel } from "@/components/dashboard/rule-details"
import { useView, type View } from "@/components/dashboard/view-switch"
import { useWithdraw, WithdrawProvider } from "@/components/dashboard/withdraw-provider"
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { useMedia } from "@/hooks/use-media"
import { useOverview, type Need, type OverviewData } from "@/hooks/use-overview"
import { usePermissions } from "@/hooks/use-permissions"
import { attackKey, slotColor, type Attack } from "@/lib/attack-rates"
import { canEnd, type RuleRow } from "@/lib/rule-row"
import { cn } from "@/lib/utils"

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
  const found = rule ? { address: rule.mitigation.victim_ip, vector: rule.mitigation.vector } : need ?? attack

  if (!found) return null
  const { address, vector } = found
  const place = { victim_ip: address, vector }
  const key = attackKey(place)

  return { id, key, address, vector, need, attack: attack ?? attackOf(place), rule: rule ?? (need ? null : ruleOf({ key })) }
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

/** The same item can be on the page more than once; the first one that can be seen gets the focus. */
function elementOf(id: string): HTMLElement | null {
  const all = [...document.querySelectorAll<HTMLElement>(`[data-item="${CSS.escape(id)}"]`)]

  return all.find((element) => element.getClientRects().length > 0) ?? all[0] ?? null
}

const main = () => document.getElementById("main-content")

/** Dialogs and menus that are open, other than the details. */
const OTHER_LAYER = ':is([role="dialog"], [role="alertdialog"], [role="menu"])[data-open]:not([data-details])'

/** The outline of the page. */
function Loading({ view }: { view: View }) {
  const card = "h-[111px]"

  return (
    <div aria-hidden="true" className="grid gap-4">
      {view === "live" ? <Skeleton className="h-83" /> : null}
      <div className="grid grid-cols-2 gap-3 md:gap-4 @2xl:grid-cols-4"><Skeleton className={card} /><Skeleton className={card} /><Skeleton className={card} /><Skeleton className={card} /></div>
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
  const withdraw = useWithdraw()
  const { canWithdraw } = usePermissions()
  const isWide = useMedia("(min-width: 1280px)")
  const isPhone = useMedia("(max-width: 639px)")
  const [selected, setSelected] = useState<string | null>(null)
  const subject = useSubject(selected, data)
  const popup = useRef<HTMLDivElement>(null)
  /** What the sheet showed last; nothing is selected any more when it gives the focus back. */
  const shown = useRef<string | null>(null)
  const selection = useMemo((): Selection => ({ id: selected, select: setSelected }), [selected])

  useEffect(() => { if (selected !== null) shown.current = selected }, [selected])

  function close() {
    const from = selected
    setSelected(null)

    if (isWide && from) (elementOf(from) ?? main())?.focus()
  }

  const onKey = useEffectEvent((event: KeyboardEvent) => {
    const { target, key } = event

    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return

    if (!(target instanceof HTMLElement) || target.closest("input, textarea, select, [contenteditable]") || document.querySelector(OTHER_LAYER)) return

    if (key === "j" || key === "k") {
      const ids = [...new Set([...document.querySelectorAll<HTMLElement>("[data-item]")].map(({ dataset }) => dataset.item ?? ""))]
      const place = selected === null ? -1 : ids.indexOf(selected)
      const next = ids[key === "j" ? Math.min(ids.length - 1, place + 1) : Math.max(0, place - 1)]

      if (next === undefined) return
      event.preventDefault()
      setSelected(next)

      // In the sheet the focus stays where it is.
      if (isWide) elementOf(next)?.focus()
    } else if (!subject) {
      return
    } else if (key === "Escape" && isWide) {
      event.preventDefault()
      close()
    } else if (key === "w" && subject.rule && canWithdraw && canEnd(subject.rule)) {
      event.preventDefault()
      withdraw(subject.rule.mitigation, elementOf(subject.id))
    } else if (key === "Enter" && (target.dataset.item === subject.id || !target.closest("a, button, [role=button], [role=link]"))) {
      event.preventDefault()
      router.push(subject.rule ? `/mitigations/${subject.rule.id}` : attackHref(subject.address, subject.need))
    }
  })

  useEffect(() => {
    window.addEventListener("keydown", onKey)

    return () => window.removeEventListener("keydown", onKey)
  }, [])

  // SAFETY: React passes custom properties on, but its types do not know them.
  const color = { "--attack": subject?.attack ? slotColor(data.slotOf(subject.attack)) : undefined } as CSSProperties

  const details = subject && (subject.rule
    ? <RulePanel key={subject.rule.id} row={subject.rule} attack={subject.attack} Title={isWide ? "h2" : SheetTitle} onClose={close} />
    : <AttackPanel key={subject.id} address={subject.address} vector={subject.vector} service={data.namesOf(subject.address)?.service ?? null} attack={subject.attack} need={subject.need} isRuleDue={data.due.has(subject.key)} Title={isWide ? "h2" : SheetTitle} onClose={close} />)

  const panel = details && <div className="contents" style={color}>{details}</div>

  return (
    <div data-shows-rules data-wide={view === "live" || (isWide && panel) ? "" : undefined} className="flex">
      <div className={cn("@container grid min-w-0 flex-1 grid-cols-[minmax(0,1fr)] content-start gap-4 pt-5", isWide && panel && "pr-6")}>
        <h1 className="min-h-7 text-xl font-semibold tracking-tight text-balance">{data.title}</h1>
        {data.isSettled ? (
          <>
            <Needs data={data} selection={selection} />
            {view === "live" ? <LiveView data={later} selection={selection} /> : <OverviewView data={later} selection={selection} />}
          </>
        ) : <Loading view={view} />}
      </div>
      {isWide ? (panel ? (
        <aside data-details aria-label="Details" className="sticky top-(--bar) -mr-6 -mb-16 flex h-[calc(100dvh-var(--bar))] w-100 shrink-0 flex-col border-l bg-card">{panel}</aside>
      ) : null) : (
        <Sheet open={panel !== null} onOpenChange={(open, details) => {
          // The withdrawal has its own keys and clicks.
          if (document.querySelector(OTHER_LAYER)) details.cancel()
          else if (!open) setSelected(null)
        }}>
          <SheetContent
            ref={popup}
            data-details
            initialFocus={popup}
            finalFocus={() => (shown.current ? elementOf(shown.current) : null) ?? main()}
            side={isPhone ? "bottom" : "right"}
            showCloseButton={false}
            className="gap-0 outline-none data-[side=bottom]:h-[88dvh] data-[side=bottom]:rounded-t-xl data-[side=right]:w-105 data-[side=right]:sm:max-w-none"
          >
            {panel}
          </SheetContent>
        </Sheet>
      )}
    </div>
  )
}

/** The first page, as the Overview or as the Live view. Both show the same data and open the same details. */
export function MainPage() {
  return <WithdrawProvider fallback={main}><Content /></WithdrawProvider>
}
