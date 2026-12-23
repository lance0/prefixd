import { useEffect, useId, useRef, type ReactNode } from "react"
import { ChevronRight, RefreshCw } from "lucide-react"
import { Label } from "@/components/ui/label"

/** In a dialog it is an alert. Elsewhere the page says what is wrong. */
export function FieldError({ id, message, inDialog = false }: { id: string; message?: string; inDialog?: boolean }) {
  return message ? <p id={`${id}-error`} role={inDialog ? "alert" : undefined} className="text-xs text-destructive">{message}</p> : null
}

/**
 * A labeled control with its help and its error. The control names `${id}-help` and `${id}-error` itself.
 * A live region would keep the dialog around it in sight of a screen reader while another one is above it.
 */
export function Field({ id, label, help, error, inDialog = false, children }: { id: string; label: ReactNode; help?: ReactNode; error?: string; inDialog?: boolean; children: ReactNode }) {
  return (
    <div className="grid min-w-0 content-start gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      {children}
      {help ? <p id={`${id}-help`} aria-live={inDialog ? undefined : "polite"} className="text-xs text-muted-foreground">{help}</p> : null}
      <FieldError id={id} message={error} inDialog={inDialog} />
    </div>
  )
}

/** What is seldom set. It is open when something in it is, and its closed line names that. An error in it opens it. */
export function More({ title, set, isOpen = set !== "", hasError = false, children }: { title: string; set: string; isOpen?: boolean; hasError?: boolean; children: ReactNode }) {
  const wasOpen = useRef(isOpen)
  const details = useRef<HTMLDetailsElement>(null)

  useEffect(() => { if (hasError && details.current) details.current.open = true }, [hasError])

  return (
    <details ref={details} open={wasOpen.current} className="group border-t pt-3">
      <summary className="flex w-fit max-w-full cursor-pointer list-none items-center gap-1.5 rounded-sm font-medium [&::-webkit-details-marker]:hidden">
        <ChevronRight aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground transition-transform group-open:rotate-90 motion-reduce:transition-none" />
        {title}<span className="truncate font-normal text-muted-foreground group-open:hidden">{set}</span>
      </summary>
      <div className="space-y-3.5 pt-3.5 pb-1">{children}</div>
    </details>
  )
}

export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="grid gap-4 border-t pt-5 first:border-t-0 first:pt-0">
      <h3 className="font-semibold">{title}</h3>
      {children}
    </section>
  )
}

export function Submitting() {
  return <><RefreshCw className="animate-spin motion-reduce:animate-none" aria-hidden="true" />Submitting…</>
}

interface ChoiceProps<T extends string> {
  legend: string
  value: T
  options: readonly { value: T; label: string; sentence: string }[]
  disabled: boolean
  onChange: (value: T) => void
}

/** A few ways to go, each with a sentence that says what it means. */
export function Choice<T extends string>({ legend, value, options, disabled, onChange }: ChoiceProps<T>) {
  const id = useId()

  return (
    <fieldset disabled={disabled}>
      <legend className="mb-1.5 font-medium">{legend}</legend>
      <div className="grid gap-2 @xl:grid-cols-2">
        {options.map((option) => (
          <label key={option.value} htmlFor={`${id}-${option.value}`} className="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 hover:bg-foreground/3 has-checked:border-foreground/40 has-checked:bg-foreground/3">
            <input
              id={`${id}-${option.value}`}
              type="radio"
              name={`${id}-choice`}
              checked={value === option.value}
              aria-labelledby={`${id}-${option.value}-name`}
              aria-describedby={`${id}-${option.value}-sentence`}
              onChange={() => onChange(option.value)}
              className="mt-0.5 size-4 shrink-0 accent-primary"
            />
            <span className="min-w-0">
              <span id={`${id}-${option.value}-name`} className="block font-medium">{option.label}</span>
              <span id={`${id}-${option.value}-sentence`} className="block text-pretty text-muted-foreground">{option.sentence}</span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}
