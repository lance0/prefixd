"use client"

import { createContext, use, useEffect, useEffectEvent, useRef, useState, type ComponentType, type HTMLAttributes, type ReactNode } from "react"
import Link from "next/link"
import { Check, CircleDashed, Copy, Maximize2, X, type LucideIcon } from "lucide-react"
import { ErrorState } from "@/components/dashboard/states"
import { Button } from "@/components/ui/button"
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { toast } from "@/components/ui/toast"
import { useSingleKeyShortcuts } from "@/hooks/use-keyboard-shortcuts"
import { useMedia } from "@/hooks/use-media"
import { apiErrorMessage } from "@/lib/api"
import { copyText } from "@/lib/clipboard"
import { cn } from "@/lib/utils"

// The details beside a list: the same panel, parts and keys on every page that has a list.

/** Without those of a list that is out of use, while the next one is on its way, and those of a page that is not shown. */
const items = (selector: string) => [...document.querySelectorAll<HTMLElement>(selector)].filter((element) => !element.closest("table[inert], [hidden]"))

/** The same item can be on the page more than once; the first one that can be seen gets the focus. A button that opens other details has `data-opens`. */
export function elementOf(id: string): HTMLElement | null {
  const all = items(`[data-item="${CSS.escape(id)}"], [data-opens="${CSS.escape(id)}"]`)

  return all.find((element) => element.getClientRects().length > 0) ?? all[0] ?? null
}

/** For the focus when what opened a dialog is gone: the open details, or the page. */
export const detailsOrTitle = () => document.querySelector<HTMLElement>("[data-panel] [aria-label='Close details']") ?? document.querySelector<HTMLElement>("h1")

export const mainContent = () => document.getElementById("main-content")

/** Dialogs and menus that are open, other than the details. */
const OTHER_LAYER = ':is([role="dialog"], [role="alertdialog"], [role="menu"])[data-open]:not([data-details])'

export interface PanelProps {
  /** A dialog needs its own kind of title. */
  Title: "h2" | ComponentType<{ className?: string; children?: ReactNode }>
  onClose: () => void
}

/** False for a page that stays mounted with its draft while another one is open. The address then selects an item of the other one. */
export const PageIsShown = createContext(true)

interface WithDetailsProps extends Omit<HTMLAttributes<HTMLDivElement>, "id" | "onSelect"> {
  /** The selected item. Items carry their ID in `data-item`. */
  id: string | null
  onSelect: (id: string | null) => void
  /** The details of the selected item, or null when there is nothing to show. */
  panel: ((props: PanelProps) => ReactNode) | null
  /** Opens the page of the selected item. Without it Enter does what the focused element does. */
  onOpenPage?: () => void
  /** A key that is not one of these, while the details are open. True when it was used. */
  onOtherKey?: (key: string) => boolean
  /** The content takes the whole width of the window also without details. */
  isWide?: boolean
}

/**
 * A page with the details of one of its items: beside it on a wide screen, else
 * in a sheet. J and K go through the items, Enter opens the page of one, and
 * Escape closes the details and gives the focus back.
 */
export function WithDetails({ id, onSelect, panel: ownPanel, onOpenPage, onOtherKey, isWide: isAlwaysWide = false, className, children, ...props }: WithDetailsProps) {
  const isShown = use(PageIsShown)
  const [singleKeys] = useSingleKeyShortcuts()
  const panel = isShown ? ownPanel : null
  const isWide = useMedia("(min-width: 1280px)")
  const isPhone = useMedia("(max-width: 639px)")
  const popup = useRef<HTMLDivElement>(null)
  /** What the sheet showed last; nothing is selected any more when it gives the focus back. */
  const shown = useRef<string | null>(null)

  useEffect(() => { if (id !== null) shown.current = id }, [id])

  function close() {
    const from = id
    onSelect(null)

    if (isWide && from) (elementOf(from) ?? mainContent())?.focus()
  }

  const onKey = useEffectEvent((event: KeyboardEvent) => {
    const { target, key } = event

    if (!isShown || event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return

    if (!(target instanceof HTMLElement) || target.closest("input, textarea, select, [contenteditable]") || document.querySelector(OTHER_LAYER)) return

    if (singleKeys && (key === "j" || key === "k")) {
      const ids = [...new Set(items("[data-item]").map(({ dataset }) => dataset.item ?? ""))]
      const place = id === null ? -1 : ids.indexOf(id)
      const next = ids[key === "j" ? Math.min(ids.length - 1, place + 1) : Math.max(0, place - 1)]

      if (next === undefined) return
      event.preventDefault()
      onSelect(next)

      // In the sheet the focus stays where it is.
      if (isWide) elementOf(next)?.focus()
    } else if (!panel) {
      return
    } else if (key === "Escape" && isWide) {
      event.preventDefault()
      close()
    } else if (key === "Enter" && onOpenPage && (target.dataset.item === id || !target.closest("a, button, [role=button], [role=link]"))) {
      event.preventDefault()
      onOpenPage()
    } else if (singleKeys && onOtherKey?.(key)) {
      event.preventDefault()
    }
  })

  useEffect(() => {
    window.addEventListener("keydown", onKey)

    return () => window.removeEventListener("keydown", onKey)
  }, [])

  const details = panel?.({ Title: isWide ? "h2" : SheetTitle, onClose: close }) ?? null

  return (
    <div {...props} data-wide={isAlwaysWide || (isWide && details) ? "" : undefined} className="flex">
      <div className={cn("@container grid min-w-0 flex-1 grid-cols-[minmax(0,1fr)] content-start gap-4", isWide && details && "pr-6", className)}>
        {children}
      </div>
      {isWide ? (details ? (
        <aside data-details aria-label="Details" className="sticky top-(--bar) -mr-6 -mb-16 flex h-[calc(100dvh-var(--bar))] w-100 shrink-0 flex-col border-l bg-card">{details}</aside>
      ) : null) : (
        <Sheet open={details !== null} onOpenChange={(open, change) => {
          // A dialog above the details has its own keys and clicks.
          if (document.querySelector(OTHER_LAYER)) change.cancel()
          else if (!open) onSelect(null)
        }}>
          <SheetContent
            ref={popup}
            data-details
            initialFocus={popup}
            finalFocus={() => (shown.current ? elementOf(shown.current) : null) ?? mainContent()}
            side={isPhone ? "bottom" : "right"}
            showCloseButton={false}
            className="gap-0 outline-none data-[side=bottom]:h-[88dvh] data-[side=bottom]:rounded-t-xl data-[side=right]:w-105 data-[side=right]:sm:max-w-none"
          >
            {details}
          </SheetContent>
        </Sheet>
      )}
    </div>
  )
}

export function PanelFrame({ Title, onClose, title, isAddress = true, href, note, actions, children }: PanelProps & {
  title: ReactNode
  /** The title is an address, so its letters have one width. */
  isAddress?: boolean
  /** The page that has more, opened with Enter. */
  href?: string
  note: ReactNode
  actions?: ReactNode
  children: ReactNode
}) {
  return (
    <div data-panel className="flex min-h-0 flex-1 flex-col">
      <div className="@container border-b px-5 pt-4 pb-4">
        {/* With large text the buttons stand above the title, which has the whole line. */}
        <div className="flex items-start gap-1 @max-3xs:flex-wrap-reverse @max-3xs:justify-end">
          <div className="min-w-0 flex-1 @max-3xs:basis-full">
            <Title className={cn("text-base leading-6 font-medium wrap-anywhere", isAddress && "font-mono")}>{title}</Title>
            <p className="wrap-anywhere text-muted-foreground">{note}</p>
          </div>
          {href ? <Button variant="ghost" size="icon-sm" nativeButton={false} role="link" aria-label="Open the full page" title="Open the full page (Enter)" render={<Link href={href} />} className="text-muted-foreground"><Maximize2 /></Button> : null}
          <Button variant="ghost" size="icon-sm" aria-label="Close details" onClick={onClose} className="-mr-1.5 text-muted-foreground"><X /></Button>
        </div>
        {actions ? <div className="mt-3 flex flex-wrap gap-2 empty:hidden">{actions}</div> : null}
      </div>
      <div className="@container min-h-0 flex-1 space-y-6 overflow-y-auto overscroll-contain px-5 py-4">{children}</div>
    </div>
  )
}

interface UnloadedPanelProps extends PanelProps {
  /** What it is: "report". */
  name: string
  id: string
  /** The read is over and did not find it. */
  isMissing: boolean
  /** Why it can be missing. */
  missing: string
  error: Error | undefined
  onRetry: () => void
}

/** For an item from a link that is not in the list: on its way, not readable, or not there. */
export function UnloadedPanel({ name, id, isMissing, missing, error, onRetry, ...props }: UnloadedPanelProps) {
  return (
    <PanelFrame {...props} title={name[0].toUpperCase() + name.slice(1)} isAddress={false} note={<span className="font-mono text-xs wrap-anywhere">{id}</span>}>
      {error ? <ErrorState title={`This ${name} could not be loaded`} detail={apiErrorMessage(error)} onRetry={onRetry} />
        : isMissing ? <Statement icon={<CircleDashed aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead={`There is no ${name} with this ID.`} rest={missing} />
          : <div role="status" aria-label={`Loading the ${name}`} className="space-y-3"><Skeleton className="h-10" /><Skeleton className="h-40" /></div>}
    </PanelFrame>
  )
}

/** What is known about the item, in one sentence and its reason. */
export function Statement({ icon, lead, rest }: { icon: ReactNode; lead: ReactNode; rest: ReactNode }) {
  return (
    <div className="flex gap-2.5">
      {icon}
      <div className="min-w-0 text-pretty wrap-break-word">
        <p className="font-medium">{lead}</p>
        {rest ? <p className="mt-0.5 text-muted-foreground">{rest}</p> : null}
      </div>
    </div>
  )
}

/** What the page says about the address in its search box. It stands there before it has something to say, so that a screen reader hears it. */
export function Answer({ children }: { children: ReactNode }) {
  return <div role="status" className="grid gap-2 rounded-xl border bg-card px-4 py-3.5 empty:hidden">{children}</div>
}

/** Below an answer from a list that could not be read again. */
export const OldAnswer = () => <p className="pl-6.5 text-pretty text-warning">This is from an earlier read, so it can have changed.</p>

/** The links below an answer. */
export function AnswerLinks({ children }: { children: ReactNode }) {
  return <p className="flex flex-wrap gap-x-5 gap-y-1 pl-6.5">{children}</p>
}

export function Fact({ icon: Icon, label, children }: { icon: LucideIcon; label: string; children: ReactNode }) {
  // With large text the two do not fit side by side.
  return (
    <div className="flex flex-wrap items-start gap-x-3 py-1.5">
      <dt className="flex w-30 shrink-0 items-center gap-2 text-muted-foreground"><Icon aria-hidden="true" className="size-3.5 shrink-0" />{label}</dt>
      <dd className="min-w-0 grow basis-36 wrap-anywhere">{children}</dd>
    </div>
  )
}

export function Heading({ children, aside, level: Level = "h3" }: { children: ReactNode; aside?: ReactNode; level?: "h2" | "h3" }) {
  return <div className="mb-2 flex flex-wrap items-baseline justify-between gap-x-3"><Level className="font-medium">{children}</Level>{aside ? <span className="text-xs text-muted-foreground tabular-nums">{aside}</span> : null}</div>
}

/** A quiet link at the end of the details, to what belongs to the item. */
export function MoreLink({ icon: Icon, href, children }: { icon: LucideIcon; href: string; children: ReactNode }) {
  return <Link href={href} className="flex w-fit items-center gap-2 rounded-sm py-0.5 text-muted-foreground hover:text-foreground"><Icon aria-hidden="true" className="size-3.5" />{children}</Link>
}

/** Copies `text` and says so in its place. */
export function CopyButton({ text, label }: { text: string; label: string }) {
  const [isCopied, setIsCopied] = useState(false)

  useEffect(() => {
    if (!isCopied) return
    const timer = setTimeout(() => setIsCopied(false), 2000)

    return () => clearTimeout(timer)
  }, [isCopied])

  const copy = async () => {
    if (await copyText(text)) setIsCopied(true)
    else toast.error("Copy failed — clipboard unavailable", { subject: "copy" })
  }

  return (
    <button type="button" onClick={() => { void copy() }} aria-label={label} title={label} className="-my-1 inline-flex size-7 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground max-md:-my-2 max-md:size-9">
      {isCopied ? <Check aria-hidden="true" className="size-3.5 text-success" /> : <Copy aria-hidden="true" className="size-3.5" />}
    </button>
  )
}

/** A path or an address of the web. It breaks only before its slashes. */
export function Path({ label, children }: { label: string; children: string }) {
  return (
    <span className="flex items-start gap-1">
      <span className="min-w-0 font-mono text-xs leading-5">{children.split(/(?<=[^/])(?=\/)/).map((part, index) => <span key={`${index}${part}`} className="inline-block max-w-full wrap-anywhere">{part}</span>)}</span>
      <CopyButton text={children} label={label} />
    </span>
  )
}

/** An identifier in full, with a button that copies it. */
export function Id({ children, name }: { children: string; name: string }) {
  return <span className="flex items-start gap-1"><span className="min-w-0 font-mono text-xs leading-5 wrap-anywhere">{children}</span><CopyButton text={children} label={`Copy ${name}`} /></span>
}

const FIRST = 5

/** The first ones, and the rest when somebody asks for them. */
export function Several<T>({ all, first = FIRST, what, children }: { all: T[]; first?: number; what: string; children: (one: T, index: number) => ReactNode }) {
  const [isOpen, setIsOpen] = useState(false)

  return (
    <>
      <ul className="-mt-1">{(isOpen ? all : all.slice(0, first)).map(children)}</ul>
      {all.length > first ? <button type="button" aria-expanded={isOpen} onClick={() => setIsOpen(!isOpen)} className="rounded-sm py-0.5 text-muted-foreground underline underline-offset-4 hover:text-foreground">{isOpen ? `Only the first ${first}` : `All ${all.length.toLocaleString("en-US")} ${what}`}</button> : null}
    </>
  )
}
