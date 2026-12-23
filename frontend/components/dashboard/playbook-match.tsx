import { useId } from "react"
import { Checkbox } from "@/components/ui/checkbox"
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

/** The conditions that the form shows on demand, by name, so that a closed form does not hide them. */
export function moreConditions({ source, customer_id: customer, service_id: service, require_top_ports: hasPorts, scope }: Match): string[] {
  return [scope === "prefix" ? "whole network" : "", source ? `detector ${source}` : "", customer ? `customer ${customer}` : "", service ? `service ${service}` : "", hasPorts ? "ports needed" : ""].filter(Boolean)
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
    <div className="grid min-w-0 content-start gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <NativeSelect
        id={id}
        className="w-full"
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
      <p id={`${id}-hint`} className={`text-xs text-pretty empty:hidden ${warning ? "text-warning" : "text-muted-foreground"}`}>
        {disabled ? "Networks have no service." : warning ? "The inventory does not have it, so this playbook matches nothing." : !options ? (loading ? "Loading inventory…" : "Inventory unavailable") : null}
      </p>
    </div>
  )
}

interface MatchFieldsProps {
  saving: boolean
  match: Match
  onChange: (match: Match) => void
}

/** From which size on it answers. The text of a field that is no number is kept beside the match. */
export function SizeFields({ saving, match, text, onChange }: Omit<MatchFieldsProps, "onChange"> & { text: FloorText; onChange: (match: Match, text: FloorText) => void }) {
  const id = useId()

  return (
    <div className="grid gap-x-4 gap-y-3.5 @xl:grid-cols-2">
      {floors.map((key) => {
        const value = text[key] ?? String(match[key] ?? "")
        const valid = validFloor(value)
        const packets = key === "min_pps"
        const inputId = `${id}-${key}`

        return (
          <div key={key} className="grid min-w-0 content-start gap-1.5">
            <Label htmlFor={inputId}>{packets ? "Minimum packets/s (pps)" : "Minimum bits/s (bps)"}</Label>
            <Input readOnly={saving} id={inputId} className="tabular-nums" inputMode="numeric" placeholder="Any size" value={value}
              aria-invalid={!valid} aria-describedby={`${inputId}-hint`}
              onChange={(event) => {
                const raw = event.target.value
                const next = { ...match }

                if (raw === "") delete next[key]
                else if (validFloor(raw)) next[key] = Number(raw)
                onChange(next, { ...text, [key]: raw })
              }} />
            <p id={`${inputId}-hint`} aria-live="polite" className={`text-xs ${valid ? "text-muted-foreground" : "text-destructive"}`}>
              {!valid ? "Digits only: 0–9007199254740991." : floorHint(value, packets)}
            </p>
          </div>
        )
      })}
    </div>
  )
}

/** Whose attacks it answers, and which detector has to report them. */
export function MoreFields({ match, customers, loading, saving, sources, onChange }: MatchFieldsProps & { loading?: boolean; customers?: ConfigCustomer[]; sources: string[] }) {
  const id = useId()

  const services = customers?.filter((customer) => !match.customer_id || customer.customer_id === match.customer_id)
    .flatMap((customer) => customer.services.map((service) => service.service_id))

  function setField(key: "source" | "customer_id" | "service_id", value: string) {
    const next = { ...match }

    if (value) next[key] = value
    else delete next[key]
    onChange(next)
  }

  return (
    <div className="space-y-3.5">
      <div className="grid gap-x-4 gap-y-3.5 @xl:grid-cols-3">
        <div className="grid min-w-0 content-start gap-1.5">
          <Label htmlFor={`${id}-source`}>Detector</Label>
          <Input readOnly={saving} id={`${id}-source`} list={`${id}-sources`} value={match.source ?? ""} placeholder="Any detector"
            onChange={(event) => setField("source", event.target.value)} />
          <datalist id={`${id}-sources`}>{sources.map((source) => <option key={source} value={source} />)}</datalist>
        </div>
        <InventoryField saving={saving} label="Customer" loading={loading} value={match.customer_id} options={customers?.map((customer) => customer.customer_id)} onChange={(v) => setField("customer_id", v)} />
        <InventoryField saving={saving} label="Service" loading={loading} value={match.service_id} options={services && [...new Set(services)]} disabled={match.scope === "prefix"} onChange={(v) => setField("service_id", v)} />
      </div>
      <div className="flex items-start gap-2.5">
        <Checkbox id={`${id}-ports`} className="mt-0.5" disabled={saving} checked={match.require_top_ports ?? false} onCheckedChange={(checked) => onChange({ ...match, require_top_ports: checked === true })} />
        <Label htmlFor={`${id}-ports`} className="cursor-pointer leading-5 font-normal">Only reports that name destination ports</Label>
      </div>
    </div>
  )
}
