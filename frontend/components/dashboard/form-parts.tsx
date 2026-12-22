import type { ReactNode } from "react"
import { RefreshCw } from "lucide-react"
import { Label } from "@/components/ui/label"

export function FieldError({ id, message }: { id: string; message?: string }) {
  return message ? <p id={`${id}-error`} className="text-xs text-destructive">{message}</p> : null
}

/** A labeled control with its help and its error. The control names `${id}-help` and `${id}-error` itself. */
export function Field({ id, label, help, error, children }: { id: string; label: ReactNode; help?: ReactNode; error?: string; children: ReactNode }) {
  return (
    <div className="grid min-w-0 content-start gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      {children}
      {help ? <p id={`${id}-help`} aria-live="polite" className="text-xs text-muted-foreground">{help}</p> : null}
      <FieldError id={id} message={error} />
    </div>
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
