"use client"

import { useState } from "react"
import { Loader2, RefreshCw } from "lucide-react"
import { useSWRConfig } from "swr"
import { ProtectionLossSamples, RELOAD_ALTERNATIVE, useProtectionLossConfirmation } from "@/components/dashboard/protection-loss-dialog"
import { Button } from "@/components/ui/button"
import { reloadConfiguration } from "@/hooks/use-config-draft"
import { usePermissions } from "@/hooks/use-permissions"
import { reloadStatus, reloadStatusClass, type ReloadStatus } from "@/lib/api"

/** Reads the files of the controller again: the button, what came of it, and the question before protection is lost. */
export function useReload() {
  const { mutate } = useSWRConfig()
  const { canReloadConfig } = usePermissions()
  const [reloading, setReloading] = useState(false)
  const [status, setStatus] = useState<ReloadStatus | null>(null)
  const protection = useProtectionLossConfirmation()

  const reload = async () => {
    setReloading(true)
    setStatus(null)

    try {
      await protection.run({
        action: (confirmProtectionLoss) => reloadConfiguration(mutate, confirmProtectionLoss),
        confirmLabel: "Confirm reload",
        alternative: RELOAD_ALTERNATIVE,
        onResult: (outcome) => {
          const result = reloadStatus(outcome)
          setStatus(result)

          // Keys waiting on a restart stay visible until the next reload.
          if (result.tone === "ok") setTimeout(() => setStatus(null), 5000)
        },
        onError: (error) => { setStatus(reloadStatus(error)) },
      })
    } finally {
      setReloading(false)
    }
  }

  const button = canReloadConfig ? (
    <Button variant="outline" onClick={() => { void reload() }} disabled={reloading || protection.busy} title="Reads inventory, playbooks, correlation and alerting from the files again">
      {reloading ? <Loader2 className="animate-spin motion-reduce:animate-none" aria-hidden="true" /> : <RefreshCw aria-hidden="true" />}<span className="max-sm:sr-only">Reload</span>
    </Button>
  ) : null

  const result = status ? (
    <div className="space-y-1">
      <p role="status" className={reloadStatusClass[status.tone]}>{status.text}</p>
      {status.protection ? <ProtectionLossSamples impact={status.protection} /> : null}
    </div>
  ) : null

  return { button, result, dialog: protection.dialog }
}
