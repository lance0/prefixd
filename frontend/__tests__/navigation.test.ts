// @vitest-environment node

import { readdirSync } from "node:fs"
import path from "node:path"
import { getRedirectUrl, unstable_getResponseFromNextConfig } from "next/experimental/testing/server"
import { describe, expect, it } from "vitest"
import nextConfig from "@/next.config.mjs"
import { ALL_PAGES, placeOf, SECTIONS } from "@/lib/navigation"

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
  ])("sends %s to %s with the rest of its query", async (old, pathname, query) => {
    const { status, to } = await redirectOf(old)
    expect(status).toBe(307)
    expect(parts(to)).toMatchObject({ path: pathname, query })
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
    ["/", null, "Overview", "Overview"],
    ["/mitigations", null, "Rules", "Rules"],
    ["/mitigations/4b8e", null, "Rules", "Rules"],
    ["/correlation/groups", null, "Attacks", "Attacks"],
    ["/correlation/groups/4b8e", null, "Attacks", "Attacks"],
    ["/events", null, "History", "Reports"],
    ["/audit-log", null, "History", "Changes"],
    ["/ip-history", null, "History", "One address"],
    ["/outgoing-attacks", null, "History", "Outgoing attacks"],
    ["/config", null, "Playbooks", "Playbooks"],
    ["/config", "playbooks", "Playbooks", "Playbooks"],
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
  ])("%s with tab %s is in %s, %s", (pathname, tab, section, page) => {
    const place = placeOf(pathname, tab)
    expect(place.section.label).toBe(section)
    expect(ALL_PAGES.find(({ href }) => href === place.href)?.label).toBe(page)
  })

  it("marks every link of a section as the current page once it is open", () => {
    for (const section of SECTIONS) {
      for (const { href } of section.pages) {
        const url = new URL(href, BASE)
        expect(placeOf(url.pathname, url.searchParams.get("tab"))).toEqual({ section, href })
      }
    }
  })

  it("has every page of the dashboard, so none is lost", () => {
    const routes = readdirSync(path.join(__dirname, "../app/(dashboard)"), { recursive: true, encoding: "utf8" })
      .filter((file) => path.basename(file) === "page.tsx")
      .map((file) => `/${path.dirname(file)}`.replace(/^\/\.$/, "/").replace("[id]", "4b8e"))

    expect(routes.length).toBeGreaterThan(10)

    // A page that the menu does not know falls back to Overview.
    for (const route of routes.filter((route) => route !== "/")) expect(placeOf(route, null).section.label, route).not.toBe("Overview")
  })

  it("keeps the letters of the shortcuts apart", () => {
    const keys = ALL_PAGES.flatMap(({ key }) => (key ? [key] : []))
    expect(new Set(keys).size).toBe(keys.length)
    expect(Object.fromEntries(ALL_PAGES.flatMap(({ key, href }) => (key ? [[key, href]] : [])))).toEqual({
      o: "/", m: "/mitigations", e: "/events", r: "/correlation", a: "/audit-log", i: "/inventory", h: "/ip-history", c: "/config", s: "/scrubbers", y: "/admin",
    })
  })
})
