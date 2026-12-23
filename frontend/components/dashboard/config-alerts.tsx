"use client"

import { useMemo, useState, type ReactNode } from "react"
import { toast } from "@/components/ui/toast"
import { AlertTriangle } from "lucide-react"
import { Button } from "@/components/ui/button"
import type { ConfigDraft } from "@/hooks/use-config-draft"
import { usePermissions } from "@/hooks/use-permissions"
import { apiErrorMessage } from "@/lib/api"
import { copyText } from "@/lib/clipboard"
import { CONFIG_CONFLICT_COPY } from "@/lib/config-conflict"
import { diffLines, type DiffLine } from "@/lib/config-revision"

/** A draft as text. Typed secrets are left out of `text` and named in `retype`. */
export interface DraftText {
  text: string
  retype?: string[]
}

export const HIDDEN_SECRET = "(typed secret, not shown)"

/** Why a configuration editor cannot save, and the way out of it. */
export function ConfigAlerts<T>({ draft, toText, mine, note, onLoad }: {
  draft: ConfigDraft<T>
  toText: (version: T) => string
  mine: () => DraftText
  /** What the copied draft is good for. */
  note: string
  onLoad: () => void
}) {
  const { canReloadConfig } = usePermissions()
  const { base, newer, conflict, problem, busy } = draft

  return (
    <>
      <SavedUnread draft={draft} />
      {draft.unsupported ? (
        <Notice title="Saving from the dashboard is off.">
          This controller sends no configuration revision, so a save could overwrite another change. Upgrade the controller.
        </Notice>
      ) : null}
      {conflict === "version_changed" ? (
        <Notice title="This configuration changed while you were editing.">
          {newer ? "Saving is off until you load the newer version." : "Saving is off until the newer version can be read."}
          {draft.maybeOwn ? " Your last save got no clear answer, so the newer version may be your own save." : null}
        </Notice>
      ) : conflict === "file_changed" ? (
        <Notice
          title={CONFIG_CONFLICT_COPY.file_changed.title}
          action={canReloadConfig ? (
            <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => { void draft.reload() }}>
              Reload configuration
            </Button>
          ) : null}
        >
          {CONFIG_CONFLICT_COPY.file_changed.description}
        </Notice>
      ) : conflict === "restart_required" ? (
        <Notice
          title={CONFIG_CONFLICT_COPY.restart_required.title}
          action={(
            <div className="flex flex-wrap gap-2">
              {canReloadConfig ? (
                <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => { void draft.reload() }}>
                  Reload configuration
                </Button>
              ) : null}
              <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => { void draft.retry() }}>
                Check again
              </Button>
            </div>
          )}
        >
          {CONFIG_CONFLICT_COPY.restart_required.beforeFile}
          <code className="font-mono">{CONFIG_CONFLICT_COPY.restart_required.file}</code>
          {CONFIG_CONFLICT_COPY.restart_required.afterFile}
        </Notice>
      ) : null}
      {problem ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/5 p-3 text-xs">
          <p role="alert" className="min-w-0 break-words text-destructive">
            {apiErrorMessage(problem, base ? "The latest version could not be read. Your draft is still here." : "Showing the last version that was read.")}
          </p>
          <Button type="button" variant="outline" size="sm" onClick={() => { void draft.retry() }} disabled={busy}>Retry</Button>
        </div>
      ) : null}
      {base && newer ? (
        <Review busy={busy} before={toText(base)} newer={toText(newer)} mine={mine} note={note} onLoad={onLoad} />
      ) : null}
    </>
  )
}

/** After a save whose follow-up read failed; what is on screen may already be out of date. */
export function SavedUnread<T>({ draft }: { draft: ConfigDraft<T> }) {
  if (!draft.savedUnread) return null

  return (
    <Notice
      title="Your change was saved, but the latest version could not be read."
      action={(
        <Button type="button" variant="outline" size="sm" disabled={draft.busy} onClick={() => { void draft.retry() }}>Retry</Button>
      )}
    >
      This page shows your save. Someone else may have changed the configuration since.
    </Notice>
  )
}

function Notice({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 p-3 text-xs">
      <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" aria-hidden="true" />
      <div className="min-w-0 space-y-2">
        <div role="status">
          <p className="font-medium text-foreground">{title}</p>
          <p className="text-muted-foreground">{children}</p>
        </div>
        {action}
      </div>
    </div>
  )
}

function Review({ busy, before, newer, mine, note, onLoad }: {
  busy: boolean
  before: string
  newer: string
  mine: () => DraftText
  note: string
  onLoad: () => void
}) {
  const [open, setOpen] = useState(false)

  return (
    <details className="rounded-md border bg-card text-xs" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary className="cursor-pointer rounded-md p-3 text-sm font-medium focus-visible:ring-2 focus-visible:ring-ring">
        Review the newer version
      </summary>
      {open ? <ReviewBody busy={busy} before={before} newer={newer} mine={mine()} note={note} onLoad={onLoad} /> : null}
    </details>
  )
}

function ReviewBody({ busy, before, newer, mine, note, onLoad }: {
  busy: boolean
  before: string
  newer: string
  mine: DraftText
  note: string
  onLoad: () => void
}) {
  const retype = mine.retype ?? []

  return (
    <div className="space-y-3 border-t p-3">
      <div className="grid gap-3 lg:grid-cols-2">
        <Version title="Newer saved version" before={before} text={newer} />
        <Version title="Your draft" before={before} text={mine.text} />
      </div>
      <p className="text-muted-foreground">
        Marked lines differ from the version you started with. {note}
      </p>
      {retype.length > 0 ? (
        <p>Typed secrets are not shown or copied. Type these again: {retype.join(", ")}.</p>
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={async () => {
            if (await copyText(mine.text)) toast.success("Draft copied", { subject: "copy" })
            else toast.error("Copy failed. Select the text of your draft and copy it.", { subject: "copy" })
          }}
        >
          Copy my draft
        </Button>
        <Button
          type="button"
          size="sm"
          disabled={busy}
          onClick={() => {
            // The question blocks the page, so the version it loads is the one on screen.
            if (window.confirm("Load the newer version? It replaces your draft.")) onLoad()
          }}
        >
          Load the newer version
        </Button>
      </div>
    </div>
  )
}

type VersionRow = { line: DiffLine } | { omitted: number }

function visibleRows(lines: DiffLine[], context: number) {
  const keep = new Set<number>()
  let remaining = 0

  for (let index = 0; index < lines.length; index++) {
    if (lines[index].change) {
      keep.add(index)
      remaining = context
    } else if (remaining > 0) {
      keep.add(index)
      remaining--
    } else {
      remaining = 0
    }
  }

  remaining = 0

  for (let index = lines.length - 1; index >= 0; index--) {
    if (lines[index].change) {
      keep.add(index)
      remaining = context
    } else if (remaining > 0) {
      keep.add(index)
      remaining--
    } else {
      remaining = 0
    }
  }

  const rows: VersionRow[] = []
  let hidden = false
  let cursor = 0

  while (cursor < lines.length) {
    if (keep.has(cursor)) {
      rows.push({ line: lines[cursor] })
      cursor++
      continue
    }

    let count = 0

    while (cursor < lines.length && !keep.has(cursor)) {
      count++
      cursor++
    }

    hidden = true
    rows.push({ omitted: count })
  }

  return { rows, hidden }
}

export function Version({ title, before, text, context, showAll = true, onShowAllChange }: {
  title: string
  before: string
  text: string
  context?: number
  showAll?: boolean
  onShowAllChange?: (showAll: boolean) => void
}) {
  const lines = useMemo(() => diffLines(before, text), [before, text])
  const collapsed = useMemo(() => context === undefined || showAll ? { rows: lines.map((line) => ({ line })), hidden: false } : visibleRows(lines, context), [context, lines, showAll])

  return (
    <section aria-label={title} className="min-w-0 space-y-1">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-medium">{title}</h3>
        {context !== undefined && (collapsed.hidden || showAll) ? (
          <Button type="button" variant="outline" size="sm" onClick={() => onShowAllChange?.(!showAll)}>
            {showAll ? "Show changes only" : "Show all lines"}
          </Button>
        ) : null}
      </div>
      <pre tabIndex={0} aria-label={title} className="max-h-80 max-w-full overflow-auto rounded-md border bg-muted/40 py-2 font-mono text-xs">
        {collapsed.rows.map((row, index) => {
          if ("omitted" in row) {
            return (
              <span key={index} className="block select-none bg-muted/30 px-3 text-xs italic text-muted-foreground">
                … {row.omitted} unchanged {row.omitted === 1 ? "line" : "lines"} hidden
              </span>
            )
          }

          const { line } = row
          const Line = line.change === "added" ? "ins" : line.change === "removed" ? "del" : "span"

          return (
            <Line
              key={index}
              className={
                line.change === "added" ? "block min-w-0 whitespace-pre-wrap break-words bg-warning/15 pr-3 no-underline"
                  : line.change === "removed" ? "block min-w-0 select-none whitespace-pre-wrap break-words pr-3 text-muted-foreground"
                    : "block min-w-0 whitespace-pre-wrap break-words pr-3"
              }
            >
              <span className="inline-block w-5 select-none text-center">
                {line.change === "added" ? "+" : line.change === "removed" ? "−" : ""}
              </span>
              {line.text}
              {"\n"}
            </Line>
          )
        })}
      </pre>
    </section>
  )
}
