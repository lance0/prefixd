"use client"

import { useEffect, useState } from "react"
import dynamic from "next/dynamic"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { usePermissions } from "@/hooks/use-permissions"
import { openAddRule, useAddRuleForm, type AddRuleForm } from "@/lib/add-rule"

// Few visits add a rule, so no page waits for the forms.
const BlackholeDialog = dynamic(() => import("@/components/dashboard/blackhole-dialog").then((module) => module.BlackholeDialog))
const FlowSpecRuleDialog = dynamic(() => import("@/components/dashboard/flowspec-rule-dialog").then((module) => module.FlowSpecRuleDialog))

/** Where the focus goes when the control that opened the form is gone: the page's own Add rule button, or its title. */
function pageFocus(): HTMLElement | null {
  return document.querySelector<HTMLElement>("[data-add-rule]") ?? document.querySelector<HTMLElement>("main h1")
}

/** The Add rule forms. The shell shows them once, so every page can open them with `openAddRule`. */
export function AddRuleForms() {
  const router = useRouter()
  const pathname = usePathname()
  const searchParams = useSearchParams()
  const { canWithdraw, isAdmin } = usePermissions()
  const form = useAddRuleForm()
  // A form loads playbooks and limits, so it is only there once somebody has opened it.
  const [used, setUsed] = useState<AddRuleForm[]>([])
  const linked = pathname === "/mitigations" && searchParams.get("mitigate") === "true"

  useEffect(() => {
    if (!linked) return
    openAddRule()
    const remaining = new URLSearchParams(searchParams.toString())
    remaining.delete("mitigate")
    const query = remaining.toString()
    router.replace(`${pathname}${query ? `?${query}` : ""}${window.location.hash}`, { scroll: false })
  }, [linked, pathname, router, searchParams])

  // The next person or role must not find a form that someone else opened.
  useEffect(() => () => openAddRule(null), [])

  const props = (own: AddRuleForm) => ({ open: form === own, onOpenChange: (open: boolean) => openAddRule(open ? own : null) })

  if (form && !used.includes(form)) setUsed([...used, form])

  if (!canWithdraw) return null

  return (
    <>
      {used.includes("guided") ? <FlowSpecRuleDialog {...props("guided")} canSourceOnly={isAdmin} fromPlaybook fallbackFocus={pageFocus} /> : null}
      {used.includes("rule") ? <FlowSpecRuleDialog {...props("rule")} canSourceOnly={isAdmin} fallbackFocus={pageFocus} /> : null}
      {isAdmin && used.includes("blackhole") ? <BlackholeDialog {...props("blackhole")} /> : null}
    </>
  )
}
