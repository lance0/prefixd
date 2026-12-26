import { useEffect, useId, useRef, useState, type ReactNode } from "react"
import Link from "next/link"
import { TriangleAlert } from "lucide-react"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useConfigSettings } from "@/hooks/use-api"
import { useEverySecond } from "@/hooks/use-controller-now"
import { getConfigSettings, type TransitProvider } from "@/lib/api"

// What the two dialogs for a blackhole share: which transit providers, until when, and what to know before.

/** The controller takes no longer time for a blackhole at a transit provider (ADR 029). */
export const PROVIDER_MAX_SECONDS = 3600

const ENDS = [600, 1800, 3600]

/** An attack does not wait longer for the settings. The controller checks each request anyway. */
const SETTINGS_WAIT_MS = 3_000

/**
 * Reads the settings again before `next`, which is the confirmation, so that the operator decides on
 * what they say now. It goes on without them when they do not come. After `cancel` nothing happens.
 */
export function useSettingsAgain() {
  const { mutate } = useConfigSettings()
  const [state, setState] = useState<"idle" | "reading" | "failed">("idle")
  const turn = useRef(0)

  useEffect(() => () => { turn.current++ }, [])

  const cancel = () => {
    turn.current++
    setState("idle")
  }

  const read = async (next: () => void) => {
    const own = ++turn.current
    let isWaiting = true

    const goOn = (result: "idle" | "failed") => {
      if (own !== turn.current) return
      setState(result)

      if (isWaiting) next()
      isWaiting = false
    }

    setState("reading")
    const timer = setTimeout(() => goOn("failed"), SETTINGS_WAIT_MS)

    try {
      const answer = await getConfigSettings("no-store")

      if (own === turn.current) await mutate(answer, { revalidate: false })
      goOn("idle")
    } catch {
      goOn("failed")
    } finally {
      clearTimeout(timer)
    }
  }

  return { isReading: state === "reading", hasFailed: state === "failed", read, cancel }
}

/** Another number of minutes than those. */
export type End = number | "other" | null

const count = (number: number, unit: string) => `${number} ${unit}${number === 1 ? "" : "s"}`

export const timeWords = (seconds: number) => (seconds === 3600 ? "1 hour" : seconds % 60 === 0 ? count(seconds / 60, "minute") : count(seconds, "second"))

export const familyOf = (address: string) => (address.includes(":") ? "IPv6" : "IPv4")

const isTested = (provider: TransitProvider | undefined, address: string) => (familyOf(address) === "IPv6" ? provider?.tested_ipv6 : provider?.tested_ipv4) != null

/** Those of `names` that need a confirmation of their own. One that is not in the settings any more has no known test either. */
export const untestedOf = (names: string[], providers: TransitProvider[], address: string) => names.filter((name) => !isTested(providers.find((provider) => provider.name === name), address))

/** Those of `names` that the configuration does not have any more. */
export const goneOf = (names: string[], providers: TransitProvider[]) => names.filter((name) => !providers.some((provider) => provider.name === name))

/** Why those cannot be used, or null. */
export const goneWords = (gone: string[]) => (gone.length === 0 ? null : `${listWords(gone)} ${gone.length === 1 ? "is" : "are"} not in the configuration any more. Choose again without ${gone.length === 1 ? "it" : "them"}.`)

export const END_GONE = "The chosen end is not possible any more. Go back and choose again."

/** "transit-a, transit-b and transit-c" */
export const listWords = (names: string[]) => (names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`)

/** The clock time that is `seconds` from now. */
export function EndTime({ seconds }: { seconds: number }) {
  const { formatTick, dateKey, timeZone } = useTimeFormat()
  const text = useEverySecond((now) => formatTick(now + seconds * 1000, dateKey(now + seconds * 1000) !== dateKey(now)))

  return <span className="whitespace-nowrap tabular-nums">{text}{timeZone === "UTC" ? " UTC" : ""}</span>
}

/** A line to tick. The whole line is the target. */
function Tick({ checked, onChange, disabled, describedBy, children }: { checked: boolean; onChange: (checked: boolean) => void; disabled?: boolean; describedBy?: string; children: ReactNode }) {
  const id = useId()

  return (
    <div className="flex items-start gap-2.5">
      <Checkbox id={id} checked={checked} disabled={disabled} aria-describedby={describedBy} onCheckedChange={(next) => onChange(next === true)} className="mt-0.5 bg-background" />
      <Label htmlFor={id} className="block min-w-0 font-normal wrap-anywhere peer-disabled:opacity-100">{children}</Label>
    </div>
  )
}

interface ProviderChoiceProps {
  providers: TransitProvider[]
  /** On the rule already. They stay. */
  fixed?: string[]
  value: string[]
  onChange: (names: string[]) => void
  /** Empty while nobody has typed it. */
  address: string
  help: ReactNode
}

export function ProviderChoice({ providers, fixed = [], value, onChange, address, help }: ProviderChoiceProps) {
  const id = useId()
  const gone = goneOf(value, providers)
  // One that is chosen and gone stays, so that it can be taken out.
  const names = [...new Set([...fixed, ...providers.map(({ name }) => name), ...gone])]

  return (
    <fieldset aria-describedby={`${id}-help`} className="grid min-w-0 gap-2.5">
      <legend className="mb-2.5 leading-none font-medium">Transit providers</legend>
      {names.map((name) => {
        const isFixed = fixed.includes(name)

        return (
          <Tick key={name} checked={isFixed || value.includes(name)} disabled={isFixed} onChange={(checked) => onChange(checked ? [...value, name] : value.filter((other) => other !== name))}>
            <span className="font-mono text-[0.8125rem]">{name}</span>{" "}
            {isFixed || gone.includes(name) || (address && untestedOf([name], providers, address).length > 0) ? <span className="text-muted-foreground">{isFixed ? "is on the rule" : gone.includes(name) ? "is not in the configuration any more" : `was never tested with ${familyOf(address)}`}</span> : null}
          </Tick>
        )
      })}
      <p id={`${id}-help`} className="text-xs text-pretty text-muted-foreground">{help}</p>
    </fieldset>
  )
}

interface EndChoiceProps {
  legend: string
  value: End
  minutes: string
  onChange: (end: End, minutes: string) => void
  /** In seconds from now. What is outside is not offered. */
  over?: number
  most: number
  /** An answer that changes nothing, as value 0. */
  keep?: ReactNode
  help?: ReactNode
}

/** Nothing is chosen at first, and the browser asks for it. */
export function EndChoice({ legend, value, minutes, onChange, over = 0, most, keep, help }: EndChoiceProps) {
  const id = useId()
  const [low, high] = [Math.floor(over / 60) + 1, Math.floor(most / 60)]

  // Without a full minute in between, the most is the only end there is.
  const ends = low <= high ? ENDS.filter((seconds) => seconds > over && seconds <= most) : most > over ? [most] : []

  const options: { value: Exclude<End, null>; label: ReactNode }[] = [
    ...(keep ? [{ value: 0, label: keep }] : []),
    ...ends.map((seconds) => ({ value: seconds, label: timeWords(seconds) })),
    ...(low <= high ? [{ value: "other" as const, label: "Other" }] : []),
  ]

  return (
    <fieldset aria-describedby={help ? `${id}-help` : undefined} className="min-w-0">
      <legend className="mb-1.5 leading-none font-medium">{legend}</legend>
      <div className="flex flex-wrap items-center gap-2">
        {options.map((option) => (
          <label key={option.value} className="flex min-h-9 cursor-pointer items-center gap-2 rounded-lg border px-3 hover:bg-foreground/3 has-checked:border-foreground/40 has-checked:bg-foreground/3">
            <input type="radio" required name={`${id}-end`} checked={value === option.value} onChange={() => onChange(option.value, minutes)} className="size-4 shrink-0 accent-primary" />
            {option.label}
          </label>
        ))}
        {value === "other" ? (
          <span className="flex items-center gap-2">
            <Input type="number" required aria-label="Minutes from now" min={low} max={high} step={1} value={minutes} onChange={(event) => onChange("other", event.target.value)} className="w-20 font-mono" />
            minutes
          </span>
        ) : null}
      </div>
      {help ? <p id={`${id}-help`} className="mt-2 text-xs text-pretty text-muted-foreground">{help}</p> : null}
    </fieldset>
  )
}

/** The chosen time in seconds from now, 0 for "keep", or null when it is not one of the offered. */
export function secondsOf(end: End, minutes: string, over: number, most: number): number | null {
  const seconds = end === "other" ? Number(minutes || Number.NaN) * 60 : end

  if (seconds === null || seconds === 0) return seconds

  return Number.isInteger(seconds) && seconds > over && seconds <= most ? seconds : null
}

/** What the operator is about to do. It gets the focus, so that it is read before anything else. */
export function Consequence({ children }: { children: ReactNode }) {
  const box = useRef<HTMLDivElement>(null)

  useEffect(() => box.current?.focus(), [])

  return <div ref={box} tabIndex={-1} className="space-y-2 rounded-xl bg-muted/50 p-4 text-pretty wrap-anywhere ring-1 ring-foreground/10 outline-none">{children}</div>
}

/** One warning and one answer for each provider without a test. Nothing is ticked by itself. */
export function UntestedProviders({ names, address, confirmed, onChange }: { names: string[]; address: string; confirmed: string[]; onChange: (names: string[]) => void }) {
  const id = useId()

  // A name can have a space, and an id cannot.
  return names.map((name, index) => (
    <div key={name} className="flex gap-2.5 rounded-xl bg-destructive/10 p-4">
      <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-destructive" />
      <div className="grid min-w-0 gap-2.5">
        <p id={`${id}-${index}`} className="text-pretty wrap-anywhere"><strong className="font-medium text-destructive">{name} was never tested with {familyOf(address)}.</strong> It can ignore the route, or drop more than this address.</p>
        <Tick checked={confirmed.includes(name)} describedBy={`${id}-${index}`} onChange={(checked) => onChange(checked ? [...confirmed, name] : confirmed.filter((other) => other !== name))}>Use {name} without a test</Tick>
      </div>
    </div>
  ))
}

export const SettingsNotRead = () => <p role="status" className="text-pretty text-warning">The configuration could not be read again. The controller still checks this request.</p>

/** A button that can no longer be used loses the focus, and a keyboard would be outside of the dialog. */
export function Refusal({ children }: { children: ReactNode }) {
  const box = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (document.activeElement === document.body || document.activeElement?.matches(":disabled")) box.current?.focus()
  }, [])

  return <div ref={box} role="alert" tabIndex={-1} className="outline-none rounded-lg bg-destructive/10 p-3 text-pretty wrap-anywhere text-destructive">{children}</div>
}

/** Nobody knows whether it was saved, so it must not be sent a second time from here. */
export function OutcomeUnknown({ address, onLeave }: { address: string; onLeave: () => void }) {
  const link = "text-foreground underline underline-offset-4"

  return (
    <div role="alert" className="space-y-2 rounded-xl bg-warning/10 p-4 text-pretty">
      <p className="font-medium text-warning">Nobody knows whether this was saved.</p>
      <p>The controller did not confirm it. Do not send it again. Look first at <Link href={`/mitigations?q=${encodeURIComponent(address)}&status=all`} onClick={onLeave} className={link}>the rules for this address</Link> and at <Link href={`/audit-log?victim_ip=${encodeURIComponent(address)}`} onClick={onLeave} className={link}>the changes</Link>.</p>
    </div>
  )
}
