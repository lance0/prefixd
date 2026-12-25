import type { Series } from "@/lib/rates-chart"
import { cn } from "@/lib/utils"

export function Swatch({ color }: { color: string }) {
  return <span aria-hidden="true" className="size-2 shrink-0 rounded-[3px]" style={{ background: color }} />
}

/** What the colors stand for. */
export function Legend({ series, className }: { series: Series[]; className?: string }) {
  return (
    <ul className={cn("flex flex-wrap gap-x-5 gap-y-1 text-xs", className)}>
      {series.map(({ key, label, detail, color }) => (
        <li key={key} className="flex max-w-full items-center gap-2"><Swatch color={color} /><span title={label} className={cn("min-w-0 truncate", key !== "other" && "font-mono")}>{label}</span>{detail ? <span className="text-muted-foreground @max-4xl:hidden">{detail}</span> : null}</li>
      ))}
    </ul>
  )
}
