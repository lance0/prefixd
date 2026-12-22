"use client"

import { useEffect, useId, useRef, useState, type MouseEvent, type ReactNode } from "react"
import { AlertTriangle, Loader2 } from "lucide-react"
import { Button } from "@/components/ui/button"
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
import { apiErrorMessage } from "@/lib/api"
import type { ConflictReason } from "@/lib/config-revision"

const NOTICE_TITLE = "Someone changed this configuration while you were editing."

export function ConfigRevisionNotice({
  kind,
  summary,
  reviewOpen = false,
  onReview,
  onDiscard,
  disabled = false,
}: {
  kind: ConflictReason
  summary?: string
  reviewOpen?: boolean
  onReview?: () => void
  onDiscard: () => void
  disabled?: boolean
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      aria-atomic="true"
      className="rounded-md border border-warning/40 bg-warning/10 p-3 text-xs"
    >
      <div className="flex items-start gap-2">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
        <div className="min-w-0 flex-1 space-y-1.5">
          {kind === "version_changed" ? (
            <>
              <p className="font-medium text-foreground">{NOTICE_TITLE}</p>
              {summary ? <p className="text-muted-foreground">{summary}</p> : null}
              <div className="flex flex-wrap gap-2 pt-0.5">
                {onReview ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={onReview}
                    disabled={disabled}
                    aria-expanded={reviewOpen}
                  >
                    Review the new version
                  </Button>
                ) : null}
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={onDiscard}
                  disabled={disabled}
                >
                  Discard my draft
                </Button>
              </div>
            </>
          ) : kind === "file_changed" ? (
            <>
              <p className="font-medium text-foreground">This configuration file was edited on disk.</p>
              <p className="text-muted-foreground">
                Use{" "}
                <a href="/config" className="font-medium text-foreground underline underline-offset-2">
                  Reload configuration
                </a>{" "}
                to load the file, then try again.
              </p>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onDiscard}
                disabled={disabled}
              >
                Discard my draft
              </Button>
            </>
          ) : (
            <>
              <p className="font-medium text-foreground">The controller must be restarted to load this configuration.</p>
              <p className="text-muted-foreground">
                Restart the controller, or put the alerting configuration in{" "}
                <code className="rounded bg-muted px-1 py-0.5 font-mono">alerting.yaml</code> and reload.
              </p>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onDiscard}
                disabled={disabled}
              >
                Discard my draft
              </Button>
            </>
          )}
        </div>
      </div>
    </div>
  )
}

export function ConfigReviewPanel({
  onKeepDraft,
  onClose,
  children,
}: {
  onKeepDraft: () => void
  onClose: () => void
  children: ReactNode
}) {
  const id = useId()
  const heading = useRef<HTMLHeadingElement>(null)

  useEffect(() => {
    heading.current?.focus()
  }, [])

  return (
    <section
      aria-labelledby={id}
      className="rounded-md border bg-card p-3 text-xs shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id={id} ref={heading} tabIndex={-1} className="text-sm font-medium outline-none">
          New version
        </h3>
        <Button type="button" variant="ghost" size="sm" onClick={onClose}>
          Close review
        </Button>
      </div>
      <div className="mt-2 max-h-64 overflow-auto rounded-md border bg-muted/40 p-3 text-xs">
        {children}
      </div>
      <div className="mt-3 flex flex-wrap justify-end gap-2">
        <Button type="button" size="sm" onClick={onKeepDraft}>
          Keep my draft on top of this version
        </Button>
      </div>
    </section>
  )
}

export function DiscardDraftDialog({
  open,
  onOpenChange,
  onConfirm,
  busy = false,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onConfirm: () => void
  busy?: boolean
}) {
  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Discard your draft?</AlertDialogTitle>
          <AlertDialogDescription>
            Your unsaved changes will be replaced by the latest configuration on the controller.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
          <AlertDialogAction
            onClick={(event: MouseEvent<HTMLButtonElement>) => {
              event.preventDefault()
              onConfirm()
            }}
            disabled={busy}
            className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
          >
            {busy ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : null}
            Discard draft
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

export function ConfigRevisionAlerts({
  conflictKind,
  summary,
  reviewOpen,
  reviewContent,
  syncError,
  refreshing,
  disabled = false,
  onReview,
  onCloseReview,
  onKeepDraft,
  onRefresh,
  onDiscard,
}: {
  conflictKind: ConflictReason | null
  summary: string
  reviewOpen: boolean
  reviewContent?: ReactNode
  syncError: Error | null
  refreshing: boolean
  disabled?: boolean
  onReview: () => void
  onCloseReview: () => void
  onKeepDraft: () => void
  onRefresh: () => void
  onDiscard: () => Promise<void> | void
}) {
  const [discardOpen, setDiscardOpen] = useState(false)
  const [discarding, setDiscarding] = useState(false)

  if (!conflictKind && !syncError && !reviewOpen) return null

  return (
    <div className="space-y-2">
      {conflictKind ? (
        <ConfigRevisionNotice
          kind={conflictKind}
          summary={summary}
          reviewOpen={reviewOpen}
          onReview={onReview}
          onDiscard={() => setDiscardOpen(true)}
          disabled={disabled || discarding}
        />
      ) : null}
      {syncError ? (
        <ConfigSyncError error={syncError} onRetry={onRefresh} retrying={refreshing} />
      ) : null}
      {reviewOpen && conflictKind === "version_changed" && reviewContent ? (
        <ConfigReviewPanel onKeepDraft={onKeepDraft} onClose={onCloseReview}>
          {reviewContent}
        </ConfigReviewPanel>
      ) : null}
      <DiscardDraftDialog
        open={discardOpen}
        onOpenChange={setDiscardOpen}
        onConfirm={() => {
          setDiscarding(true)
          void Promise.resolve(onDiscard()).finally(() => {
            setDiscarding(false)
            setDiscardOpen(false)
          })
        }}
        busy={discarding}
      />
    </div>
  )
}

export function ConfigSyncError({
  error,
  onRetry,
  retrying = false,
}: {
  error: Error
  onRetry: () => void
  retrying?: boolean
}) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/5 p-3 text-xs"
    >
      <p className="text-destructive">
        {apiErrorMessage(error, "Your draft is still here. Retry before saving.")}
      </p>
      <Button type="button" variant="outline" size="sm" onClick={onRetry} disabled={retrying}>
        {retrying ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : null}
        Retry
      </Button>
    </div>
  )
}
