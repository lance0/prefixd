"use client"

import Link from "next/link"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { usePermissions } from "@/hooks/use-permissions"
import { confirmLeave } from "@/hooks/use-unsaved-changes"
import { pagesFor, placeOf } from "@/lib/navigation"
import { cn } from "@/lib/utils"

/** The pages of History or Settings. On a phone, more pages than fit become one select. */
export function SectionNav() {
  const router = useRouter()
  const { section, href: current } = placeOf(usePathname(), useSearchParams().get("tab"))
  const permissions = usePermissions()

  if (!section) return null
  const pages = pagesFor(section.pages, permissions)
  const many = pages.length > 4

  return (
    <nav aria-label={section.label} className="page-width">
      <div className={cn("flex h-12 items-center gap-6 whitespace-nowrap phone:gap-5", many && "phone:hidden")}>
        {pages.map(({ href, label }) => (
          <Link
            key={href}
            href={href}
            aria-current={href === current ? "page" : undefined}
            className="flex min-h-10 items-center rounded-sm text-muted-foreground hover:text-ink aria-[current=page]:font-semibold aria-[current=page]:text-ink phone:min-h-11"
          >
            {label}
          </Link>
        ))}
      </div>
      {many ? (
        <div className="hidden pt-3 phone:block">
          <NativeSelect
            aria-label={section.label}
            className="w-full font-semibold"
            value={current ?? ""}
            onChange={({ target: { value } }) => { if (confirmLeave(value)) router.push(value) }}
          >
            {current === null ? <NativeSelectOption value="">{section.label}</NativeSelectOption> : null}
            {pages.map(({ href, label }) => <NativeSelectOption key={href} value={href}>{label}</NativeSelectOption>)}
          </NativeSelect>
        </div>
      ) : null}
    </nav>
  )
}
