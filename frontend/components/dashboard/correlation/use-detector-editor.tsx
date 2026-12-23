"use client"

import { useRef, useState, type ReactNode } from "react"
import type { SWRResponse } from "swr"
import { SavedUnread } from "@/components/dashboard/config-alerts"
import { useConfigSaveReview } from "@/components/dashboard/config-save-review"
import { mainContent } from "@/components/dashboard/details"
import { toast } from "@/components/ui/toast"
import { useConfigDraft, useReloadBoundary, type SaveFailure } from "@/hooks/use-config-draft"
import { usePermissions } from "@/hooks/use-permissions"
import { getCorrelationConfigResponse, updateCorrelationConfig, type CorrelationConfig, type CorrelationConfigResponse } from "@/lib/api"
import { correlationReview } from "@/lib/config-change-review"
import { reportRemovalFailure } from "@/lib/config-removal"
import { AgreementDialog } from "./agreement-dialog"
import { CorrelationAlerts } from "./correlation-alerts"
import type { EditorProps } from "./editor-dialog"
import { SourceDialog, type SourceDraft } from "./source-dialog"
import { WebhookDialog } from "./webhook-dialog"

/** What is edited. Without a name it is a new one. */
export type EditTarget = { kind: "agreement" } | { kind: "source" | "webhook"; name: string }

export interface DetectorEditor {
  edit: (target: EditTarget, opener?: HTMLElement | null) => void
  remove: (kind: "source" | "webhook", name: string, opener?: HTMLElement | null) => void
  /** Stands above the list. */
  notices: ReactNode
  dialogs: ReactNode
}

const REMOVAL = {
  source: (name: string, config: CorrelationConfig) => (config.sources[name]?.mode === "corroborating"
    ? `Without settings "${name}" is a detector like any other: its confirming signals are refused, and a report that it sends to /v1/events can start a rule.`
    : `prefixd still takes the reports of "${name}", with the weight for detectors without settings (${config.default_weight}).`),
  webhook: (name: string) => `The controller will refuse what "${name}" sends to /v1/signals/webhook/${name}. Its earlier reports stay.`,
}

const without = (config: CorrelationConfig, kind: "source" | "webhook", name: string): CorrelationConfig => (kind === "source"
  ? { ...config, sources: Object.fromEntries(Object.entries(config.sources).filter(([other]) => other !== name)) }
  : { ...config, webhook_adapters: config.webhook_adapters?.filter((adapter) => adapter.name !== name) })

/**
 * The settings, the detectors and their webhooks are one document on the
 * controller. One draft for all of them, and one form at a time, so that no
 * form can make the draft of another one old.
 */
export function useDetectorEditor(response: SWRResponse<CorrelationConfigResponse, Error>): DetectorEditor {
  const { data } = response
  const { canReloadConfig } = usePermissions()
  const doc = useConfigDraft("correlation", response, getCorrelationConfigResponse)
  const [target, setTarget] = useState<EditTarget | null>(null)
  const opener = useRef<HTMLElement | null>(null)
  // A save can end after another render.
  const now = useRef({ doc, data })
  now.current = { doc, data }

  const review = useConfigSaveReview<CorrelationConfig>({
    staleKey: `${data?.revision ?? ""}\u0000${data?.loaded_at ?? ""}`,
    draftKey: "",
    currentRevision: () => now.current.doc.base?.revision ?? now.current.data?.revision,
  })

  useReloadBoundary(review.close)

  /** Shows the changes and saves them; throws the refusal of the controller. */
  const save = async (from: CorrelationConfigResponse, config: CorrelationConfig, done: string, more?: { warning: string; onFailure: (failure: SaveFailure<CorrelationConfigResponse>) => void }) => {
    if (!from.revision || doc.unsupported) return false

    return review.request({
      ...correlationReview(from.config, config),
      revision: from.revision,
      payload: config,
      warning: more?.warning,
      // A removal takes its own button away.
      returnFocus: more ? opener : undefined,
      fallbackFocus: more ? { current: mainContent() } : undefined,
      save: async (payload) => {
        const saved = await now.current.doc.save((revision) => updateCorrelationConfig(payload, revision), from, more?.onFailure)

        if (saved) {
          toast.success(done, { subject: "correlation" })
          setTarget(null)
        }

        return { saved }
      },
    })
  }

  const close = () => {
    review.close()
    doc.end()
    setTarget(null)
  }

  // SAFETY: only elements of this page have the focus here.
  const focused = () => document.activeElement as HTMLElement | null

  const edit: DetectorEditor["edit"] = (next, from = focused()) => {
    opener.current = from
    doc.start()
    setTarget(next)
  }

  const remove = async (kind: "source" | "webhook", name: string, from: HTMLElement | null) => {
    if (!data) return

    if (!data.revision || doc.unsupported) {
      toast.warning("Removing from the dashboard is off, because this controller sends no configuration revision. Upgrade the controller.")

      return
    }

    opener.current = from
    let failure: SaveFailure<CorrelationConfigResponse> | null = null

    const report = (error?: Error) => reportRemovalFailure({
      name,
      expectedRevision: data.revision,
      latestRevision: failure?.latest?.revision ?? now.current.data?.revision,
      reason: failure?.reason ?? null,
      error,
      canReload: canReloadConfig,
      reload: () => { void now.current.doc.reload() },
    })

    try {
      const saved = await save(data, without(data.config, kind, name), kind === "source" ? `Settings of ${name} removed` : `Webhook ${name} removed`, {
        warning: REMOVAL[kind](name, data.config),
        onFailure: (info) => { failure = info },
      })

      if (!saved) report()
    } catch (error) {
      report(error instanceof Error ? error : new Error("Failed to update the correlation configuration"))
    }
  }

  /** The newer version may not have what is edited any more. */
  const loadNewer = () => {
    const latest = doc.newer?.config

    if (target && target.kind !== "agreement" && target.name) {
      const wasThere = has(doc.base?.config, target.kind, target.name)

      if (wasThere && !has(latest, target.kind, target.name)) {
        toast.warning(target.kind === "source" ? `The settings of "${target.name}" were removed in the newer version.` : `The webhook "${target.name}" was removed in the newer version.`)
        close()

        return
      }
    }

    doc.start()
  }

  const { base } = doc

  const editor = <T,>(from: CorrelationConfigResponse, apply: (draft: T) => CorrelationConfig, done: (draft: T) => string): EditorProps<T> => ({
    busy: doc.busy,
    saveBlocked: doc.saveBlocked,
    notice: review.notice,
    alerts: (draft) => <CorrelationAlerts draft={doc} mine={apply(draft)} onLoad={loadNewer} />,
    onSave: (draft) => save(from, apply(draft), done(draft)),
    onChange: review.close,
    onClose: close,
    finalFocus: () => (opener.current?.isConnected ? opener.current : mainContent()),
  })

  return {
    edit,
    remove: (kind, name, from = focused()) => { void remove(kind, name, from) },
    notices: target ? null : <SavedUnread draft={doc} />,
    dialogs: (
      <>
        {target && base ? <EditForm key={base.revision} target={target} base={base} editor={editor} /> : null}
        {review.dialog}
        {doc.protectionDialog}
      </>
    ),
  }
}

function has(config: CorrelationConfig | undefined, kind: "source" | "webhook", name: string): boolean {
  return kind === "source" ? Object.hasOwn(config?.sources ?? {}, name) : config?.webhook_adapters?.some((adapter) => adapter.name === name) ?? false
}

interface EditFormProps {
  target: EditTarget
  base: CorrelationConfigResponse
  editor: <T>(from: CorrelationConfigResponse, apply: (draft: T) => CorrelationConfig, done: (draft: T) => string) => EditorProps<T>
}

function EditForm({ target, base, editor }: EditFormProps) {
  const { config } = base

  if (target.kind === "agreement") return <AgreementDialog config={config} {...editor<CorrelationConfig>(base, (draft) => draft, () => "Settings for all detectors saved")} />

  if (target.kind === "source") {
    return (
      <SourceDialog
        name={target.name}
        saved={Object.hasOwn(config.sources, target.name) ? config.sources[target.name] : undefined}
        defaultWeight={config.default_weight}
        existing={Object.keys(config.sources)}
        {...editor<SourceDraft>(base, ({ name, settings }) => ({ ...config, sources: { ...config.sources, [name || "new-source"]: settings } }), ({ name }) => `Settings of ${name} saved`)}
      />
    )
  }

  const adapters = config.webhook_adapters ?? []
  const saved = target.name ? adapters.find(({ name }) => name === target.name) ?? null : null

  return (
    <WebhookDialog
      saved={saved}
      existing={adapters.map(({ name }) => name)}
      {...editor(base, (draft) => ({ ...config, webhook_adapters: saved ? adapters.map((adapter) => (adapter === saved ? draft : adapter)) : [...adapters, draft] }), ({ name }) => `Webhook ${name} saved`)}
    />
  )
}
