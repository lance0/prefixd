"use client"

import { useCallback, useEffect, useRef, useState, type ReactNode, type RefObject } from "react"
import { Loader2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import type { ConfirmedTakeover, ObserveSwitchReport } from "@/lib/api"
import { Version } from "./config-alerts"
import { SwitchConfirmationSection } from "./playbook-switch-dialog"

type SaveOutcome =
  | { saved: boolean }
  | { switchReports: ObserveSwitchReport[]; switchNotice: string; switchError?: string }

export const REVIEW_REVISION_CHANGED_MESSAGE = "The configuration changed while you were confirming. Review the newer version before saving again."

interface SaveReviewRequest<P> {
  changed: boolean
  revision: string
  payload: P
  before: string
  after: string
  summary: string[]
  save: (payload: P, confirmations: ConfirmedTakeover[]) => Promise<SaveOutcome>
  switchReports?: ObserveSwitchReport[]
  title?: string
  confirmLabel?: string
  warning?: string
  returnFocus?: RefObject<HTMLElement | null>
  fallbackFocus?: RefObject<HTMLElement | null>
}

interface ActiveReview<P> extends Omit<SaveReviewRequest<P>, "changed"> {
  key: number
  attempt: number
  busy: boolean
  stale: boolean
  switchNotice?: string
  staleKey: string
  draftKey: string
  opener: HTMLElement | null
  resolve: (saved: boolean) => void
  reject: (cause: unknown) => void
}

function usableFocus(element: HTMLElement | null | undefined): element is HTMLElement {
  return Boolean(element?.isConnected) && !(element instanceof HTMLButtonElement && element.disabled) && !element?.matches(":disabled")
}

function SaveReviewDialog<P>({ active, onCancel, onConfirm }: {
  active: ActiveReview<P>
  onCancel: () => void
  onConfirm: (confirmations: ConfirmedTakeover[]) => void
}) {
  const { title, summary, before, after, busy, switchReports, switchNotice, confirmLabel, warning, opener, returnFocus, fallbackFocus } = active
  const [showAll, setShowAll] = useState(false)
  const [confirmations, setConfirmations] = useState<ConfirmedTakeover[] | null>(null)
  const hasSwitch = Boolean(switchReports && switchReports.length > 0)
  const label = confirmLabel ?? (hasSwitch ? "Save switch to observe" : "Save changes")

  return (
    <Dialog open onOpenChange={(next: boolean) => { if (!next && !busy) onCancel() }}>
      <DialogContent
        showCloseButton={false}
        className="flex max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] max-w-3xl flex-col gap-0 overflow-hidden p-0"
        onCloseAutoFocus={(event: Event) => {
          const target = [returnFocus?.current, fallbackFocus?.current, opener].find(usableFocus)

          if (target) {
            event.preventDefault()
            target.focus()
          }
        }}
      >
        <DialogHeader className="shrink-0 space-y-1 border-b p-4 text-left">
          <DialogTitle className="[overflow-wrap:anywhere] text-base sm:text-lg">{title}</DialogTitle>
          <DialogDescription>Review what will change. Nothing is sent until you confirm. Secret values are hidden.</DialogDescription>
        </DialogHeader>
        <div role="region" aria-label="Configuration changes" tabIndex={0} className="min-h-0 min-w-0 flex-1 space-y-4 overflow-y-auto p-4 outline-none focus-visible:ring-2 focus-visible:ring-ring">
          {warning ? <p role="status" className="rounded-md border border-warning/40 bg-warning/10 p-3 text-sm">{warning}</p> : null}
          {summary.length > 0 ? (
            <section aria-label="Summary of changes" className="space-y-1.5">
              <h3 className="text-sm font-medium">What changes</h3>
              <ul className="list-disc space-y-0.5 pl-5 text-sm">
                {summary.map((entry, index) => <li key={`${entry}-${index}`} className="break-words">{entry}</li>)}
              </ul>
            </section>
          ) : null}
          <Version title="What will be sent" before={before} text={after} context={3} showAll={showAll} onShowAllChange={setShowAll} />
          {switchReports && switchReports.length > 0 ? (
            <SwitchConfirmationSection reports={switchReports} notice={switchNotice} onConfirmationsChange={setConfirmations} />
          ) : null}
        </div>
        <DialogFooter className="shrink-0 border-t p-4">
          <Button type="button" variant="outline" size="sm" onClick={onCancel} disabled={busy}>Cancel</Button>
          <Button type="button" size="sm" disabled={busy || (hasSwitch && confirmations === null)} onClick={() => { onConfirm(hasSwitch ? confirmations ?? [] : []) }}>
            {busy ? <Loader2 className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" /> : null}
            {busy ? "Saving…" : label}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export interface ConfigSaveReview<P> {
  request: (input: SaveReviewRequest<P>) => Promise<boolean>
  noChange: () => boolean
  close: () => void
  notice: string | null
  busy: boolean
  open: boolean
  dialog: ReactNode
}

/** One dialog for every configuration save: the draft against its starting version, then send exactly that draft. */
export function useConfigSaveReview<P>({ staleKey, draftKey, currentRevision }: {
  staleKey: string
  draftKey: string
  currentRevision: () => string | undefined
}): ConfigSaveReview<P> {
  const [active, setActive] = useState<ActiveReview<P> | null>(null)
  const activeRef = useRef<ActiveReview<P> | null>(null)
  const keys = useRef({ staleKey, draftKey })
  const currentRevisionRef = useRef(currentRevision)
  keys.current = { staleKey, draftKey }
  currentRevisionRef.current = currentRevision
  const sequence = useRef(0)
  const [notice, setNotice] = useState<string | null>(null)

  const close = useCallback(() => {
    setNotice(null)
    const current = activeRef.current

    if (!current) return
    setActive(null)

    if (current.busy) {
      current.stale = true

      return
    }

    activeRef.current = null
    current.resolve(false)
  }, [])

  useEffect(() => {
    setNotice(null)
    const current = activeRef.current

    if (!current || (current.staleKey === staleKey && current.draftKey === draftKey)) return
    close()
  }, [staleKey, draftKey, close])

  useEffect(() => () => {
    const current = activeRef.current

    if (!current) return
    activeRef.current = null
    current.resolve(false)
  }, [])

  const noChange = useCallback(() => {
    setNotice("No changes to save.")

    return false
  }, [])

  const request = useCallback((input: SaveReviewRequest<P>): Promise<boolean> => {
    setNotice(null)

    const { changed, ...review } = input

    if (!changed) {
      setNotice("No changes to save.")

      return Promise.resolve(false)
    }

    const previous = activeRef.current

    if (previous) {
      activeRef.current = null
      setActive(null)
      previous.resolve(false)
    }

    const key = ++sequence.current

    return new Promise((resolve, reject) => {
      const next: ActiveReview<P> = {
        ...review,
        key,
        attempt: 1,
        busy: false,
        stale: false,
        switchNotice: undefined,
        warning: review.warning,
        switchReports: review.switchReports,
        staleKey: keys.current.staleKey,
        draftKey: keys.current.draftKey,
        opener: document.activeElement instanceof HTMLElement ? document.activeElement : null,
        resolve,
        reject,
      }

      activeRef.current = next
      setActive(next)
    })
  }, [])

  const confirm = useCallback(async (confirmations: ConfirmedTakeover[]) => {
    const current = activeRef.current

    if (!current || current.busy) return

    if (!current.revision) {
      activeRef.current = null
      setActive(null)
      current.reject(new Error("The controller did not report a configuration revision, so nothing was saved."))

      return
    }

    if (currentRevisionRef.current() !== current.revision) {
      activeRef.current = null
      setActive(null)
      current.reject(new Error(REVIEW_REVISION_CHANGED_MESSAGE))

      return
    }

    const working = { ...current, busy: true }
    activeRef.current = working
    setActive(working)

    try {
      const outcome = await current.save(current.payload, confirmations)

      if (activeRef.current?.key !== current.key) return

      if ("switchReports" in outcome) {
        if (activeRef.current.stale) {
          activeRef.current = null
          setActive(null)
          current.reject(new Error(outcome.switchError ?? outcome.switchNotice))

          return
        }

        const next = {
          ...working,
          busy: false,
          stale: false,
          switchReports: outcome.switchReports,
          switchNotice: outcome.switchNotice,
          attempt: working.attempt + 1,
        }

        activeRef.current = next
        setActive(next)

        return
      }

      activeRef.current = null
      setActive(null)
      current.resolve(outcome.saved)
    } catch (cause) {
      if (activeRef.current?.key !== current.key) return
      activeRef.current = null
      setActive(null)
      current.reject(cause)
    }
  }, [])

  const dialog = active ? (
    <SaveReviewDialog
      key={`${active.key}:${active.attempt}`}
      active={{ ...active, title: active.title ?? "Review configuration changes" }}
      onCancel={close}
      onConfirm={(confirmations) => { void confirm(confirmations) }}
    />
  ) : null

  return { request, noChange, close, notice, busy: active?.busy ?? false, open: active !== null, dialog }
}
