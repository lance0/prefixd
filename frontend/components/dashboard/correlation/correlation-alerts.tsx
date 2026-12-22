import { ConfigAlerts, type DraftText } from "@/components/dashboard/config-alerts"
import type { ConfigDraft } from "@/hooks/use-config-draft"
import type { CorrelationConfig, CorrelationConfigResponse } from "@/lib/api"
import { toYaml } from "@/lib/config-revision"

export const SECRET_ENV_PREFIX = "PREFIXD_WEBHOOK_"

/** The controller's rule for an HMAC adapter's `secret_env`. */
export const isSecretEnv = (name = "") => /^PREFIXD_WEBHOOK_[A-Z0-9_]+$/.test(name)

/** Anything but a valid variable name may be a secret typed in its place, so it is left out. */
function correlationText(config: CorrelationConfig): DraftText {
  const retype: string[] = []

  const adapters = config.webhook_adapters?.map((adapter) => {
    if (adapter.auth.type !== "hmac" || !adapter.auth.secret_env || isSecretEnv(adapter.auth.secret_env)) return adapter
    retype.push(`${adapter.name || "new adapter"} secret env var`)

    return { ...adapter, auth: { ...adapter.auth, secret_env: undefined } }
  })

  return { text: toYaml({ ...config, webhook_adapters: adapters }), retype }
}

/** Conflict notices for one of the editors that share the correlation document. */
export function CorrelationAlerts({ draft, mine, onLoad }: {
  draft: ConfigDraft<CorrelationConfigResponse>
  /** The document this editor would save. */
  mine: CorrelationConfig
  onLoad: () => void
}) {
  return (
    <ConfigAlerts
      draft={draft}
      toText={(saved) => correlationText(saved.config).text}
      mine={() => correlationText(mine)}
      note="Use the copy of your draft as a reference while you make the change again."
      onLoad={onLoad}
    />
  )
}
