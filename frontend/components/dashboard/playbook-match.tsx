import { useId } from "react"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import type { ConfigCustomer, ConfigPlaybook } from "@/lib/api"
import { formatFloor } from "@/lib/format"

type Match = ConfigPlaybook["match"]

const floors = ["min_pps", "min_bps"] as const

export type FloorText = Partial<Record<typeof floors[number], string>>

export function validFloor(text: string) {
  return text === "" || (/^[0-9]+$/.test(text) && Number.isSafeInteger(Number(text)))
}

export function inventoryMismatch(match: Match, customers: ConfigCustomer[]) {
  if (!match.customer_id && !match.service_id) return false

  return !customers.some((customer) =>
    (!match.customer_id || customer.customer_id === match.customer_id) &&
    (!match.service_id || customer.services.some((service) => service.service_id === match.service_id)))
}

function floorHint(value: string, packets: boolean) {
  if (value === "") return "No minimum"
  const size = Number(value)

  if (size === 0) return `0 ${packets ? "pps" : "bps"} · Requires a reported value.`

  return formatFloor(size, packets)
}

export function MatchSummary({ match }: { match: Match }) {
  const details = [
    match.source && `Source: ${match.source}`,
    match.customer_id && `Customer: ${match.customer_id}`,
    match.service_id && `Service: ${match.service_id}`,
    match.min_pps !== undefined && `≥ ${match.min_pps.toLocaleString("en-US")} pps`,
    match.min_bps !== undefined && `≥ ${match.min_bps.toLocaleString("en-US")} bps`,
  ].filter(Boolean)

  return details.length ? <p className="text-xs text-muted-foreground [overflow-wrap:anywhere]">{details.join(" · ")}</p> : null
}

function InventoryField({ label, value, options, disabled, loading, saving, onChange }: {
  saving: boolean
  loading?: boolean
  label: string
  value?: string
  options: string[] | undefined
  disabled?: boolean
  onChange: (value: string) => void
}) {
  const id = useId()
  const missing = value && !options?.includes(value)
  const warning = missing && options !== undefined

  return (
    <div className="min-w-0 space-y-1">
      <Label htmlFor={id} className="text-muted-foreground">{label}</Label>
      <NativeSelect
        id={id}
        size="sm"
        className="w-full min-w-0"
        disabled={saving || disabled}
        value={value === undefined ? "any" : `id:${value}`}
        aria-describedby={`${id}-hint`}
        onChange={(event) => {
          const v = event.target.value
          onChange(v === "any" ? "" : v.slice(3))
        }}
      >
        <NativeSelectOption value="any">Any {label.toLowerCase()}</NativeSelectOption>
        {missing && <NativeSelectOption value={`id:${value}`}>{value}</NativeSelectOption>}
        {options?.map((item) => <NativeSelectOption key={item} value={`id:${item}`}>{item}</NativeSelectOption>)}
      </NativeSelect>
      <p id={`${id}-hint`} className={`min-h-4 text-xs ${warning ? "text-warning" : "text-muted-foreground"}`}>
        {disabled ? "Prefixes have no service." : warning ? "No inventory match. This playbook matches nothing until inventory changes." : !options ? (loading ? "Loading inventory…" : "Inventory unavailable") : null}
      </p>
    </div>
  )
}

export function MatchFields({ match, text, customers, loading, saving, sources, onChange }: {
  saving: boolean
  loading?: boolean
  match: Match
  text: FloorText
  customers?: ConfigCustomer[]
  sources: string[]
  onChange: (match: Match, text: FloorText) => void
}) {
  const id = useId()

  const services = customers?.filter((customer) => !match.customer_id || customer.customer_id === match.customer_id)
    .flatMap((customer) => customer.services.map((service) => service.service_id))

  function setField(key: "source" | "customer_id" | "service_id", value: string) {
    const next = { ...match }

    if (value) next[key] = value
    else delete next[key]
    onChange(next, text)
  }

  return (
    <fieldset className="min-w-0 space-y-2 pt-2">
      <legend className="text-xs font-medium">Match all specified fields</legend>
      <div className="grid gap-2 sm:grid-cols-3">
        <div className="min-w-0 space-y-1">
          <Label htmlFor={`${id}-source`} className="text-muted-foreground">Source</Label>
          <Input readOnly={saving} id={`${id}-source`} list={`${id}-sources`} value={match.source ?? ""} placeholder="Any source" className="h-8 text-xs"
            onChange={(event) => setField("source", event.target.value)} />
          <datalist id={`${id}-sources`}>{sources.map((source) => <option key={source} value={source} />)}</datalist>
        </div>
        <InventoryField saving={saving} label="Customer" loading={loading} value={match.customer_id} options={customers?.map((customer) => customer.customer_id)} onChange={(v) => setField("customer_id", v)} />
        <InventoryField saving={saving} label="Service" loading={loading} value={match.service_id} options={services && [...new Set(services)]} disabled={match.scope === "prefix"} onChange={(v) => setField("service_id", v)} />
      </div>
      <div className="grid gap-2 sm:grid-cols-2">
        {floors.map((key) => {
          const value = text[key] ?? String(match[key] ?? "")
          const valid = validFloor(value)
          const packets = key === "min_pps"
          const inputId = `${id}-${key}`

          return (
            <div key={key} className="min-w-0 space-y-1">
              <Label htmlFor={inputId} className="text-muted-foreground">{packets ? "Minimum packets/s (pps)" : "Minimum bits/s (bps)"}</Label>
              <Input readOnly={saving} id={inputId} className="h-8 font-mono text-xs" inputMode="numeric" placeholder="No minimum" value={value}
                aria-invalid={!valid} aria-describedby={`${inputId}-hint`}
                onChange={(event) => {
                  const raw = event.target.value
                  const next = { ...match }

                  if (raw === "") delete next[key]
                  else if (validFloor(raw)) next[key] = Number(raw)
                  onChange(next, { ...text, [key]: raw })
                }} />
              <p id={`${inputId}-hint`} aria-live="polite" className={`min-h-4 text-xs ${valid ? "text-muted-foreground" : "text-destructive"}`}>
                {!valid ? "Digits only: 0–9007199254740991." : floorHint(value, packets)}
              </p>
            </div>
          )
        })}
      </div>
      <p className="text-xs text-muted-foreground">A larger attack keeps the active rule’s action for the same match. {" "}
        <a className="underline underline-offset-2" href="https://github.com/lance0/prefixd/blob/main/docs/reference/configuration.md#match-criteria" target="_blank" rel="noreferrer">Match criteria</a>
      </p>
    </fieldset>
  )
}
