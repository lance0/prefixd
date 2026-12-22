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
    <header data-slot="page-header" className="mb-0 pt-10 pb-6 in-data-section:pt-6 phone:pt-6 phone:pb-4">
      {back ? (
        <Link href={back.href} className="mb-2 inline-flex items-center gap-2 text-muted-foreground hover:text-foreground">
          <ArrowLeft className="size-4" aria-hidden="true" />
          {back.label}
        </Link>
      ) : null}
      <div className="flex items-start justify-between gap-6 phone:flex-wrap phone:gap-4">
        <div className="min-w-0">
          <h1 tabIndex={-1} className="text-[34px]/10 font-semibold tracking-[-0.015em] text-balance wrap-anywhere phone:text-[28px]/[34px]">{title}</h1>
          {sentence ? <p className="mt-2 max-w-[68ch] text-pretty text-muted-foreground">{sentence}</p> : null}
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2 phone:shrink">{actions}</div> : null}
      </div>
      {meta ? <div className="mt-2 flex flex-wrap items-center gap-2">{meta}</div> : null}
    </header>
  )
}
