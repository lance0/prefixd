// @vitest-environment node

import { getRedirectUrl, unstable_getResponseFromNextConfig } from "next/experimental/testing/server"
import { describe, expect, it } from "vitest"
import nextConfig from "@/next.config.mjs"
import { ALL_PAGES, HISTORY, placeOf, SETTINGS } from "@/lib/navigation"

const BASE = "https://dashboard.example"

async function redirectOf(path: string) {
  const response = await unstable_getResponseFromNextConfig({ url: `${BASE}${path}`, nextConfig })

  return { status: response.status, to: getRedirectUrl(response)?.replace(BASE, "") ?? null }
}

/** The path and the rest of the query, in any order. */
function parts(address: string | null) {
  const url = new URL(address ?? "", BASE)

  return { path: url.pathname, query: Object.fromEntries(url.searchParams) }
}

describe("old addresses", () => {
  it.each([
    ["/correlation?tab=groups", "/correlation/groups", {}],
    ["/correlation?tab=groups&status=resolved&vector=udp_flood", "/correlation/groups", { status: "resolved", vector: "udp_flood" }],
    ["/config?tab=settings", "/admin", {}],
    ["/config?tab=settings&from=mail", "/admin", { from: "mail" }],
  ])("sends %s to %s with the rest of its query", async (old, path, query) => {
    const { status, to } = await redirectOf(old)
    expect(status).toBe(307)
    expect(parts(to)).toMatchObject({ path, query })
  })

  it.each([
    "/correlation", "/correlation?tab=signals", "/correlation?tab=config", "/correlation?tab=cache", "/correlation?tab=groupsx", "/correlation?tab=", "/correlation?view=groups",
    "/config", "/config?tab=playbooks", "/config?tab=alerting", "/config?tab=nothing",
    "/admin", "/admin?tab=tokens", "/admin?tab=settings", "/correlation/groups?tab=groups", "/mitigations?mitigate=true", "/scrubbers",
  ])("leaves %s where it is", async (address) => {
    expect(await redirectOf(address)).toEqual({ status: 200, to: null })
  })
})

describe("where an address is in the menu", () => {
  it.each([
    ["/", null, null, null],
    ["/mitigations/4b8e", null, null, null],
    ["/mitigations", null, "History", "Rules"],
    ["/events", null, "History", "Reports"],
    ["/correlation/groups", null, "History", "Groups"],
    ["/correlation/groups/4b8e", null, "History", "Groups"],
    ["/audit-log", null, "History", "Changes"],
    ["/ip-history", null, "History", null],
    ["/config", null, "Settings", "Playbooks"],
    ["/config", "playbooks", "Settings", "Playbooks"],
    ["/config", "alerting", "Settings", "Alerts"],
    ["/correlation", null, "Settings", "Detectors"],
    ["/correlation", "config", "Settings", "Detectors"],
    ["/inventory", null, "Settings", "Customers"],
    ["/scrubbers", null, "Settings", "Scrubbers"],
    ["/admin", null, "Settings", "System"],
    ["/admin", "status", "Settings", "System"],
    ["/admin", "safelist", "Settings", "Protected addresses"],
    ["/admin", "users", "Settings", "Access"],
    ["/admin", "tokens", "Settings", "Access"],
  ])("%s with tab %s is in %s, %s", (path, tab, section, page) => {
    const place = placeOf(path, tab)
    expect(place.section?.label ?? null).toBe(section)
    expect(ALL_PAGES.find(({ href }) => href === place.href)?.label ?? null).toBe(page)
  })

  it("marks every link of a section as the current page once it is open", () => {
    for (const section of [HISTORY, SETTINGS]) {
      for (const { href } of section.pages) {
        const url = new URL(href, BASE)
        expect(placeOf(url.pathname, url.searchParams.get("tab"))).toEqual({ section, href })
      }
    }
  })

  it("keeps the letters of the shortcuts apart", () => {
    const keys = ALL_PAGES.flatMap(({ key }) => (key ? [key] : []))
    expect(new Set(keys).size).toBe(keys.length)
    expect(Object.fromEntries(ALL_PAGES.flatMap(({ key, href }) => (key ? [[key, href]] : [])))).toEqual({
      o: "/", m: "/mitigations", e: "/events", r: "/correlation", a: "/audit-log", i: "/inventory", h: "/ip-history", c: "/config", s: "/scrubbers", y: "/admin",
    })
  })
})
