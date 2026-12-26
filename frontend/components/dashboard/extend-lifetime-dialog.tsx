"use client"

import { useId, useState } from "react"
import { useSWRConfig } from "swr"
import { Clock3, Loader2 } from "lucide-react"
import { toast } from "@/components/ui/toast"
import { useConfigSettings } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { apiErrorMessage, apiErrorRefused, extendMitigation, requestOutcomeUnknown, readVpnScopes, type JsonValue, type Mitigation } from "@/lib/api"
import { useTimeFormat } from "@/components/time-zone-provider"
import { atLifetimeLimit } from "@/lib/rule-ending"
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
  const reasonId = useId()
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

  const expires = Date.parse(mitigation.expires_at)
  const ended = mitigation.status === "withdrawn" || mitigation.status === "expired" || Boolean(mitigation.withdrawn_at)

  // A past deadline alone does not confirm that the rule has ended.
  function unavailable(): string | null {
    if (ended) return "This rule has already ended."
    if (!permissions.isOperator) return "Only an operator or admin can extend a rule."
    if (!settings) return "Waiting for controller settings."
    if (!(expires > now)) return Number.isNaN(expires) ? "This rule's end time cannot be read." : "This rule's end time has passed."
    if (settings.mode === "dry-run") return "This controller is in dry run, so rules cannot be extended."
    if (settings.pop !== mitigation.pop) return `This rule belongs to another POP (${mitigation.pop}).`
    if (mitigation.origin_mode === "dry-run") return "This rule was created in dry run."
    if (settings.mode !== "enforced" || mitigation.origin_mode !== "enforced") return "Enforced mode could not be confirmed."
    if (mitigation.status !== "active" && mitigation.status !== "escalated") return "This rule is not active, so it cannot be extended."
    if (mitigation.action_type === "mark") return "A mark action cannot be extended."
    if (mitigation.action_type !== "discard" && mitigation.action_type !== "police") return "Only drop and rate limit rules can be extended."
    if (!sourceOnly && mitigation.customer_id === null) return "This rule has no customer and cannot be extended."
    if (atLifetimeLimit(mitigation, settings)) return "This rule has reached its lifetime limit."
    if (sourceOnly && !scopePolicy) return "This rule's VPN scope has no source-only policy."
    if (!Number.isInteger(minimum) || !Number.isInteger(maximum) || maximum < minimum) return "No valid lifetime range is available."

    return null
  }

  const problem = unavailable()
  const eligible = problem === null

  const reasonBytes = new TextEncoder().encode(reason).length

  const valid = Number.isInteger(ttl) && ttl >= minimum && ttl <= maximum
    && reason.trim().length > 0 && reasonBytes <= 1024

  const proposed = now + ttl * 1000
  const unchanged = proposed <= expires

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
      toast.success(result.extended ? `The rule was extended to ${formatTime(result.mitigation.expires_at)}` : "The rule already lasts that long. Nothing was changed.")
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

  if (!open && (!permissions.isOperator || !settings || ended)) return null

  return <Dialog open={open} onOpenChange={(value, details) => {
    if (busy) return details.cancel()

    if (value) {
      setTtlInput(String(Math.min(maximum, Math.max(minimum, Math.ceil((expires - Date.now()) / 1000) + 300))))
      setReason("")
      setError(null)
    }

    setOpen(value)
  }}>
    {eligible ? (
      <DialogTrigger render={<Button variant="outline" size="sm"><Clock3 className="size-4" aria-hidden="true" />Extend lifetime</Button>} />
    ) : !open ? (
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <Button variant="outline" size="sm" disabled focusableWhenDisabled aria-describedby={reasonId} className="aria-disabled:opacity-60"><Clock3 aria-hidden="true" />Extend lifetime</Button>
        <p id={reasonId} className="max-w-xs text-xs text-pretty wrap-anywhere text-muted-foreground">{problem}</p>
      </div>
    ) : null}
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
        {problem && <p role="status" className="text-sm wrap-anywhere text-warning">{problem}</p>}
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
