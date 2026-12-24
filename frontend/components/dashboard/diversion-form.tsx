"use client"

import { useEffect, useRef, useState } from "react"
import { Field } from "@/components/dashboard/form-parts"
import { FlowSpecPreview } from "@/components/dashboard/flowspec-preview"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { createDiversion, previewDiversion, type DiversionPreview, type DiversionRequest, type DiversionRule, type ScrubberProfiles } from "@/lib/api"
import { parseDestination } from "@/lib/destination"
import { describeNlri, describeRow, describeTarget } from "@/lib/diversion"

interface DiversionForm { profile: string; victim: string; source: string; protocol: string; ports: string; sourcePorts: string; ttl: string; reason: string }

type FormErrors = Partial<Record<keyof DiversionForm, string>>

/** Comma-separated ports, or null when any entry is not a port. */
function parsePorts(input: string): number[] | null {
  if (!input.trim()) return []
  const ports = input.split(",").map(part => part.trim())

  return ports.every(port => /^\d{1,5}$/.test(port) && Number(port) <= 65535) ? ports.map(Number) : null
}

/** Mirrors the controller's diversion checks; the controller re-checks everything and stays authoritative. */
function validateDiversion(form: DiversionForm, profile?: ScrubberProfiles["configuration"][number]): FormErrors {
  const errors: FormErrors = {}
  const victim = parseDestination(form.victim)

  if (!form.profile) errors.profile = "Choose a scrubber."

  if (!victim) errors.victim = "Enter one address with its length, for example 203.0.113.10/32 or 2001:db8::10/128."
  else if (!victim.isCidr || victim.prefixLength !== victim.maxLength) errors.victim = `Diversion needs one host. Use ${form.victim.trim().split("/")[0]}/${victim.maxLength}.`

  if (form.source.trim()) {
    const source = parseDestination(form.source)

    if (!source?.isCidr) errors.source = "Enter an IPv4 or IPv6 network in CIDR notation."
    else if (!source.networkAligned) errors.source = `Host bits are set. Use ${source.prefix} to match that network.`
    else if (victim && source.ipv6 !== victim.ipv6) errors.source = "It must be of the same kind as the address, IPv4 or IPv6."
  }

  if (profile?.return_leg && form.protocol === "any") errors.protocol = "The return leg of this scrubber needs a protocol. Choose TCP or UDP."
  else if (profile?.return_leg && form.protocol === "6" && form.source.trim()) errors.source = "This scrubber takes no TCP diversion for only one source."

  if (parsePorts(form.ports) === null) errors.ports = "Comma-separated ports, 0-65535."

  if (form.protocol === "17" && parsePorts(form.sourcePorts) === null) errors.sourcePorts = "Comma-separated ports, 0-65535."

  if (!/^\d+$/.test(form.ttl.trim()) || Number(form.ttl) < 1 || Number(form.ttl) > 3600) errors.ttl = "Enter a whole number from 1 to 3600. The scrubber can allow less."

  if (!form.reason.trim()) errors.reason = "Enter a reason. It is kept in the log of changes."
  else if (new TextEncoder().encode(form.reason).length > 1024) errors.reason = "Reason must be at most 1024 UTF-8 bytes."

  return errors
}

/** The request for a valid form. Source ports are a UDP-only FlowSpec component. */
function toRequest(form: DiversionForm): DiversionRequest {
  const scope: DiversionRequest["scope"] = { dst_prefix: form.victim.trim(), protocol: form.protocol === "any" ? null : Number(form.protocol), dst_ports: parsePorts(form.ports) ?? [] }

  if (form.source.trim()) scope.src_prefix = form.source.trim()

  const sourcePorts = form.protocol === "17" ? parsePorts(form.sourcePorts) ?? [] : []

  if (sourcePorts.length) scope.src_ports = sourcePorts

  return { profile: form.profile, scope, ttl_seconds: Number(form.ttl), reason: form.reason }
}

// Form order, so an invalid submit focuses the first field with an error.
const FIELD_ORDER: (keyof DiversionForm)[] = ["profile", "victim", "protocol", "ports", "sourcePorts", "source", "ttl", "reason"]

const EMPTY_FORM: DiversionForm = { profile: "", victim: "", source: "", protocol: "6", ports: "", sourcePorts: "", ttl: "60", reason: "" }

interface DiversionCardProps {
  profiles: ScrubberProfiles
  /** Their state could not be read again. */
  isOld: boolean
  busy: boolean
  /** Runs one request, and says at the top of the page what went wrong. */
  action: (work: () => Promise<void>) => Promise<void>
  /** After it was saved. */
  onCreated: (message: string) => void
  onClose: () => void
}

/** Diverts the traffic of one address: what, then what the controller makes of it, then the confirmation. */
export function DiversionCard({ profiles, isOld, busy, action, onCreated, onClose }: DiversionCardProps) {
  const [form, setForm] = useState(EMPTY_FORM)
  const [touched, setTouched] = useState<Set<keyof DiversionForm>>(new Set())
  const [submitted, setSubmitted] = useState(false)
  const [preview, setPreview] = useState<DiversionPreview | null>(null)
  const [request, setRequest] = useState<DiversionRequest | null>(null)
  const [requestScope, setRequestScope] = useState("global")
  const [confirmed, setConfirmed] = useState(false)
  const editVersion = useRef(0)

  useEffect(() => { document.getElementById("scrub-profile")?.focus() }, [])

  const update = (field: keyof DiversionForm, value: string) => {
    editVersion.current += 1
    setPreview(null)
    setRequest(null)
    setRequestScope("global")
    setConfirmed(false)
    setForm((previous) => ({ ...previous, [field]: value }))
  }

  const selectedProfile = profiles.configuration.find((config) => config.id === form.profile)
  const errors = validateDiversion(form, selectedProfile)
  const state = profiles.profiles[request?.profile ?? ""]

  // Text fields show errors after blur, not on the first keystroke.
  const propsOf = (field: keyof DiversionForm) => {
    const error = submitted || touched.has(field) ? errors[field] : undefined

    return {
      field: { id: `scrub-${field}`, error },
      input: {
        id: `scrub-${field}`, value: form[field], "aria-invalid": error !== undefined, "aria-describedby": error ? `scrub-${field}-error` : undefined,
        onChange: ({ target }: { target: { value: string } }) => update(field, target.value),
        onBlur: () => setTouched((previous) => new Set(previous).add(field)),
      },
    }
  }

  const text = (field: keyof DiversionForm, label: string, more: { placeholder?: string; required?: boolean; inputMode?: "numeric" } = {}, isWide = false) => {
    const { field: box, input } = propsOf(field)

    return <div className={isWide ? "@xl:col-span-2" : undefined}><Field {...box} label={label}><Input {...input} {...more} autoComplete="off" spellCheck={field === "reason"} className={field === "reason" ? undefined : "font-mono"} /></Field></div>
  }

  const check = () => {
    setSubmitted(true)
    const invalid = FIELD_ORDER.find((field) => errors[field])

    if (invalid) {
      document.getElementById(`scrub-${invalid}`)?.focus()

      return
    }

    void action(async () => {
      const next = toRequest(form)
      const expectedScope = selectedProfile?.scope ?? "global"
      const version = editVersion.current
      const result = await previewDiversion(next, expectedScope)

      if (version !== editVersion.current) return
      setRequest(next)
      setRequestScope(expectedScope)
      setPreview(result)
      setConfirmed(false)
    })
  }

  const create = () => action(async () => {
    if (!request || !preview) return
    const result = await createDiversion({ ...request, confirmation: preview.confirmation }, requestScope)
    onCreated(result.dry_run ? "Simulation recorded. Nothing was sent to the speaker." : `The diversion of ${request.scope.dst_prefix} is saved. Its state is below.`)
  })

  const profile = propsOf("profile")
  const protocol = propsOf("protocol")

  return (
    <Card role="region" aria-labelledby="divert-title" className="@container gap-4 px-4 py-4">
      <h2 id="divert-title" className="font-semibold">Divert the traffic of one address</h2>
      <form noValidate className="grid gap-4 @xl:grid-cols-2" onSubmit={(event) => { event.preventDefault(); check() }}>
        <Field {...profile.field} label="Scrubber" help={selectedProfile?.scope && selectedProfile.scope !== "global" ? `In the routing table ${selectedProfile.scope}.` : undefined}>
          <NativeSelect {...profile.input} className="w-full" aria-required="true">
            <NativeSelectOption value="" disabled>Choose a scrubber</NativeSelectOption>
            {profiles.configuration.map(({ id }) => <NativeSelectOption key={id} value={id}>{id}</NativeSelectOption>)}
          </NativeSelect>
          {selectedProfile?.return_leg ? <p className="text-xs text-pretty text-muted-foreground">For TCP, answers of the address go through it too. So it takes no TCP diversion for one source, and needs a protocol.</p> : null}
        </Field>
        {text("victim", "Address", { required: true, placeholder: "203.0.113.10/32" })}
        <Field {...protocol.field} label="Protocol">
          <NativeSelect {...protocol.input} className="w-full">
            <NativeSelectOption value="6">TCP</NativeSelectOption>
            <NativeSelectOption value="17">UDP</NativeSelectOption>
            <NativeSelectOption value="any">Any</NativeSelectOption>
          </NativeSelect>
        </Field>
        {text("ports", "Destination ports (optional)", { placeholder: "80, 443" })}
        {form.protocol === "17" ? text("sourcePorts", "Source ports (optional)", { placeholder: "53, 123" }) : null}
        {text("source", "Only from (optional)", { placeholder: "198.51.100.0/24" })}
        {text("ttl", "Ends after, in seconds", { required: true, inputMode: "numeric" })}
        {text("reason", "Reason", { required: true }, form.protocol !== "17")}
        <div className="flex flex-wrap items-center gap-2 @xl:col-span-2">
          <Button type="submit" variant={preview ? "outline" : "default"} disabled={busy}>Preview diversion</Button>
          <Button type="button" variant="ghost" disabled={busy} onClick={onClose}>Cancel</Button>
          {preview ? null : <p className="text-muted-foreground">A preview changes nothing.</p>}
        </div>
      </form>
      {preview ? (
        <section aria-label="Preview" className="space-y-3 border-t pt-4">
          <p>{preview.candidate.dry_run ? "Simulation only" : "This will be diverted"}: <span className="font-mono text-[0.8125rem] wrap-anywhere">{describeRow(preview.candidate)}</span></p>
          {requestScope !== "global" ? <p>In the routing table {requestScope}, as confirmed by the controller.</p> : null}
          <RulePreview rule={preview.candidate.rule} scopeName={preview.candidate.profile.scope} />
          {preview.candidate.return_rule ? (
            <div className="space-y-2">
              <p className="wrap-anywhere">Return leg: {describeNlri(preview.candidate.return_rule.nlri)} → {describeTarget(preview.candidate.return_rule)} · community {preview.candidate.return_rule.export_community} · peers {(preview.candidate.profile.return_leg?.router_peers ?? []).join(", ")}</p>
              <RulePreview rule={preview.candidate.return_rule} scopeName={preview.candidate.profile.scope} />
              <p className="text-pretty text-muted-foreground">The return leg is for the answers of the address, to any destination. Both legs are confirmed, added, renewed and withdrawn together.</p>
            </div>
          ) : null}
          <p className="text-pretty text-muted-foreground">{preview.evidence}</p>
          <div className="flex items-start gap-2">
            <Checkbox id="scrub-confirm" className="mt-0.5" checked={confirmed} onCheckedChange={(checked) => setConfirmed(checked === true)} />
            <Label htmlFor="scrub-confirm" className="leading-5 font-normal">{preview.candidate.return_rule ? "I confirm both legs' traffic matches and the scrubber target." : "I confirm this traffic match and scrubber target."}</Label>
          </div>
          <Button disabled={busy || !confirmed || !request || (!preview.candidate.dry_run && (isOld || !state?.armed || !state.ready))} onClick={() => { void create() }}>{preview.candidate.dry_run ? "Record simulation" : "Start diversion"}</Button>
          {!preview.candidate.dry_run && (isOld || !state?.armed || !state.ready) ? <p className="text-pretty text-warning">{isOld ? "The state of the scrubber could not be read, so it can't start now." : "The scrubber is not ready and armed, so it can't start now."}</p> : null}
        </section>
      ) : null}
    </Card>
  )
}

/** One FlowSpec rule, rendered as the speaker-neutral rule text used elsewhere in the dashboard. */
function RulePreview({ rule, scopeName }: { rule: DiversionRule; scopeName?: string }) {
  const { nlri } = rule

  return <div className="overflow-hidden rounded-md border">
    <FlowSpecPreview
      dst_prefix={nlri.dst_prefix}
      vpn_scope={nlri.scope ? { name: scopeName ?? "", identity: nlri.scope, route_targets: rule.route_targets ?? [] } : null}
      src_prefix={nlri.src_prefix}
      protocol={nlri.protocol}
      dst_ports={nlri.dst_ports}
      src_ports={nlri.src_ports}
      tcp_flags={nlri.tcp_flags}
      action_type="redirect"
      redirect_target={describeTarget(rule)}
      rate_bps={null}
    />
  </div>
}
