import { toast } from "@/components/ui/toast"
import { requestOutcomeUnknown, serverErrors } from "./api"
import { configConflictDescription, CONFIG_CONFLICT_COPY } from "./config-conflict"
import { REVIEW_REVISION_CHANGED_MESSAGE, type ConflictReason } from "./config-revision"

export interface RemovalFailure {
  name: string
  expectedRevision: string
  latestRevision: string | undefined
  reason: ConflictReason | null
  error?: Error
  canReload: boolean
  reload: () => void
}

export function reportRemovalFailure(input: RemovalFailure): void {
  const { name, expectedRevision, latestRevision, reason, error, canReload, reload } = input
  const unknown = error ? requestOutcomeUnknown(error) : false

  if (error?.message === REVIEW_REVISION_CHANGED_MESSAGE) {
    toast.warning(`The configuration changed while you were confirming. Check "${name}" before you remove it.`)

    return
  }

  if (unknown) {
    const changed = latestRevision !== undefined && latestRevision !== expectedRevision

    toast.warning(changed
      ? `The controller did not confirm the removal, but the configuration changed. Check whether "${name}" is still there.`
      : `The controller did not confirm the removal. Check whether "${name}" is still there.`)

    return
  }

  if (error) {
    toast.error(serverErrors(error).join("; "))

    return
  }

  if (reason === "file_changed" || reason === "restart_required") {
    const copy = CONFIG_CONFLICT_COPY[reason]
    const description = configConflictDescription(reason)

    if (canReload) {
      toast.warning(copy.title, {
        description,
        action: { label: "Reload configuration", onClick: reload },
      })
    } else {
      toast.warning(copy.title, { description: `${description} Use Reload on the Configuration page.` })
    }

    return
  }

  const changed = latestRevision !== undefined && latestRevision !== expectedRevision

  if (reason === "version_changed" || changed) {
    toast.warning(`The configuration changed while you were confirming. Check "${name}" before you remove it.`)
  }
}
