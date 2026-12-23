import type { ReactNode } from "react"
import Link from "next/link"
import { ArrowLeft } from "lucide-react"

interface PageHeaderProps {
  title: ReactNode
  /** One sentence under the title. */
  note?: ReactNode
  /** At most three; the rest go in a "More" menu. */
  actions?: ReactNode
  /** The old name of `note`, for pages that have not moved yet. */
  description?: ReactNode
  /** Parent page link, for detail pages that have not moved yet. */
  back?: { href: string; label: string }
  /** Status row, for detail pages that have not moved yet. */
  meta?: ReactNode
}

/** The single page title for every dashboard route. Pages render no outer padding of their own. */
export function PageHeader({ title, note, description, back, actions, meta }: PageHeaderProps) {
  const sentence = note ?? description

  return (
    <header data-slot="page-header" className="pt-6">
      {back ? (
        <Link href={back.href} className="mb-3 inline-flex items-center gap-1.5 rounded-sm text-muted-foreground hover:text-foreground">
          <ArrowLeft className="size-4" aria-hidden="true" />
          {back.label}
        </Link>
      ) : null}
      <div className="flex items-start justify-between gap-x-6 gap-y-3 max-md:flex-wrap">
        <div className="min-w-0 max-md:flex-1 max-md:basis-60">
          <h1 tabIndex={-1} className="text-xl leading-7 font-semibold tracking-tight text-balance wrap-anywhere">{title}</h1>
          {sentence ? <p className="mt-1 max-w-[72ch] text-pretty text-muted-foreground">{sentence}</p> : null}
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2 max-md:shrink">{actions}</div> : null}
      </div>
      {meta ? <div className="mt-2 flex flex-wrap items-center gap-2 empty:hidden">{meta}</div> : null}
    </header>
  )
}
