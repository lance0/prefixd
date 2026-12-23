"use client"

import { useState } from "react"
import { useSWRConfig } from "swr"
import { Clock3, Loader2 } from "lucide-react"
import { toast } from "@/components/ui/toast"
import { useConfigSettings } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { apiErrorMessage, apiErrorRefused, extendMitigation, requestOutcomeUnknown, readVpnScopes, type JsonValue, type Mitigation } from "@/lib/api"
import { useTimeFormat } from "@/components/time-zone-provider"
import { FlowSpecPreview } from "./flowspec-preview"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"

export function ExtendLifetimeDialog({ mitigation, now, onUpdated }: {
  mitigation: Mitigation
  now: number
  onUpdated: () => Promise<void>
}) {
  const permissions = usePermissions()
  const { data: config } = useConfigSettings()
  const { mutate } = useSWRConfig()
  const { formatTime } = useTimeFormat()
  const [open, setOpen] = useState(false)
  const [ttlInput, setTtlInput] = useState("600")
  // Keep a cleared field empty; Number("") is 0, which stays invalid.
  const ttl = Number(ttlInput)
  const [reason, setReason] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const settings = config?.settings

  const object = (value: JsonValue | undefined): { [key: string]: JsonValue } =>
    value instanceof Object && !Array.isArray(value) ? value : {}

  const timers = object(settings?.timers)

  const nonnegativeInteger = (value: JsonValue | undefined) =>
    Number.isInteger(value) && Number(value) >= 0 ? Number(value) : Number.NaN

  const minimum = Math.max(1, nonnegativeInteger(timers.min_ttl_seconds))
  const sourceOnly = mitigation.dst_prefix === ""
  const scopePolicy = mitigation.vpn_scope ? readVpnScopes(settings)[mitigation.vpn_scope.name] : undefined

  const maximum = sourceOnly
    ? Math.min(nonnegativeInteger(timers.max_ttl_seconds), scopePolicy?.max_source_only_ttl_seconds ?? 0)
    : nonnegativeInteger(timers.max_ttl_seconds)

  const eligible = permissions.isOperator && settings?.mode === "enforced" && settings?.pop === mitigation.pop
    && (mitigation.customer_id !== null || sourceOnly) && (!sourceOnly || scopePolicy !== undefined)
    && mitigation.origin_mode === "enforced" && (mitigation.action_type === "discard" || mitigation.action_type === "police")
    && (mitigation.status === "active" || mitigation.status === "escalated")
    && !mitigation.withdrawn_at && Date.parse(mitigation.expires_at) > now
    && Number.isInteger(minimum) && minimum > 0 && Number.isInteger(maximum) && maximum >= minimum

  const reasonBytes = new TextEncoder().encode(reason).length

  const valid = Number.isInteger(ttl) && ttl >= minimum && ttl <= maximum
    && reason.trim().length > 0 && reasonBytes <= 1024

  const proposed = now + ttl * 1000
  const unchanged = proposed <= Date.parse(mitigation.expires_at)

  async function refresh() {
    await Promise.allSettled([
      onUpdated(),
      mutate((key) => (key === "audit" || key === "mitigations") || (Array.isArray(key) && (key[0] === "audit" || key[0] === "mitigations"))),
    ])
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault()

    if (!valid || busy || !eligible) return
    setBusy(true)
    setError(null)

    try {
      const result = await extendMitigation(mitigation.mitigation_id, ttl, reason.trim())
      await refresh()
      toast.success(result.extended ? "The rule was extended" : "The rule already lasts that long. Nothing was changed.")
      setOpen(false)
    } catch (error_) {
      await refresh()
      const error = error_ instanceof Error ? error_ : new Error("The rule could not be extended")

      if (requestOutcomeUnknown(error)) {
        setError("Nobody knows whether the rule was extended, because the controller did not confirm it. Look at the end of the rule before you try again.")
      } else if (apiErrorRefused(error)) {
        setError(apiErrorMessage(error))
      } else {
        setError("The controller did not confirm the longer time, but it may be saved. Look at the end of the rule before you try again.")
      }
    } finally {
      setBusy(false)
    }
  }

  if (!eligible && !open) return null

  return <Dialog open={open} onOpenChange={(value, details) => {
    if (busy) return details.cancel()

    if (value) {
      setTtlInput(String(Math.min(maximum, Math.max(minimum, Math.ceil((Date.parse(mitigation.expires_at) - Date.now()) / 1000) + 300))))
      setReason("")
      setError(null)
    }

    setOpen(value)
  }}>
    {eligible && <DialogTrigger render={<Button variant="outline" size="sm"><Clock3 className="size-4" aria-hidden="true" />Extend lifetime</Button>} />}
    <DialogContent showCloseButton={!busy}>
      <DialogHeader>
        <DialogTitle>Extend lifetime</DialogTitle>
        <DialogDescription>The rule stays longer and does not change otherwise. The controller checks again whether it is allowed.</DialogDescription>
      </DialogHeader>
      <form onSubmit={submit} className="space-y-4">
        <div className="overflow-hidden rounded-md border border-border"><FlowSpecPreview {...mitigation} /></div>
        {mitigation.action_type === "police" && <p className="text-sm text-muted-foreground">Exact rate: <span className="font-mono text-foreground">{mitigation.rate_bps} bps</span></p>}
        <div className="space-y-2">
          <Label htmlFor="extension-ttl">Remaining lifetime (seconds)</Label>
          <Input id="extension-ttl" type="number" min={minimum} max={maximum} step={1} value={ttlInput} disabled={busy} onChange={(event) => setTtlInput(event.target.value)} aria-describedby="extension-bounds" />
          <p id="extension-bounds" className="text-xs text-muted-foreground">{minimum}–{maximum} seconds from now, not added to the time that is left.</p>
        </div>
        <dl className="space-y-2 rounded-md border border-border bg-muted/40 p-3 text-sm">
          <div><dt className="text-muted-foreground">Ends</dt><dd>{formatTime(mitigation.expires_at, now)}</dd></div>
          <div><dt className="text-muted-foreground">{unchanged ? "Would end (unchanged)" : "Would end"}</dt><dd>{formatTime(unchanged ? mitigation.expires_at : proposed, now)}</dd></div>
        </dl>
        <p className="text-xs text-muted-foreground">The time is never made shorter. The clock of the database decides. If the rule already lasts that long, nothing is saved or recorded.</p>
        {!eligible && <p role="status" className="text-sm text-warning">This rule can no longer be extended. Look at its state and its changes first.</p>}
        <div className="space-y-2">
          <Label htmlFor="extension-reason">Reason for extending</Label>
          <Textarea id="extension-reason" required value={reason} disabled={busy} onChange={(event) => setReason(event.target.value)} placeholder="Why does this rule need more time?" aria-describedby="extension-reason-help" />
          <p id="extension-reason-help" className="text-xs text-muted-foreground">{reasonBytes} / 1,024 UTF-8 bytes. Required. It is saved with your name and the old and new end.</p>
        </div>
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={() => setOpen(false)}>Cancel</Button>
          <Button type="submit" disabled={!eligible || !valid || busy}>{busy && <Loader2 className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" />}{unchanged ? "Check again" : "Extend"}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
}
