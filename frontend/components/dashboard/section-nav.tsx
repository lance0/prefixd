"use client"

import Link from "next/link"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { usePermissions } from "@/hooks/use-permissions"
import { confirmLeave } from "@/hooks/use-unsaved-changes"
import { pagesFor, placeOf } from "@/lib/navigation"
import { cn } from "@/lib/utils"

/** Three tabs need more than a small phone, and more than four a wide window. */
const AS_SELECT = {
  phone: { nav: "max-sm:border-0", tabs: "max-sm:hidden", select: "sm:hidden" },
  narrow: { nav: "max-lg:border-0", tabs: "max-lg:hidden", select: "lg:hidden" },
}

/** The pages of History or Settings. Where they do not fit they become one select. */
export function SectionNav() {
  const router = useRouter()
  const { section, href: current } = placeOf(usePathname(), useSearchParams().get("tab"))
  const permissions = usePermissions()

  if (section.pages.length === 1) return null
  const pages = pagesFor(section.pages, permissions)
  const asSelect = pages.length > 4 ? AS_SELECT.narrow : pages.length > 2 ? AS_SELECT.phone : null

  return (
    <nav aria-label={section.label} className={cn("border-b px-4 lg:px-6", asSelect?.nav)}>
      <div className={cn("mx-auto flex min-h-11 max-w-7xl flex-wrap gap-x-5 whitespace-nowrap", asSelect?.tabs)}>
        {pages.map(({ href, label }) => (
          <Link
            key={href}
            href={href}
            aria-current={href === current ? "page" : undefined}
            className="-mb-px flex min-h-11 items-center border-b-2 border-transparent text-muted-foreground hover:text-foreground aria-[current=page]:border-foreground aria-[current=page]:font-medium aria-[current=page]:text-foreground"
          >
            {label}
          </Link>
        ))}
      </div>
      {asSelect ? (
        <div className={cn("pt-4", asSelect.select)}>
          <NativeSelect
            aria-label={section.label}
            className="w-full font-medium"
            value={current}
            onChange={({ target: { value } }) => { if (confirmLeave(value)) router.push(value) }}
          >
            {pages.map(({ href, label }) => <NativeSelectOption key={href} value={href}>{label}</NativeSelectOption>)}
          </NativeSelect>
        </div>
      ) : null}
    </nav>
  )
}
