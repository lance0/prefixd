import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import ConfigPage from "@/app/(dashboard)/config/page"
import {
  ApiError,
  apiErrorRefused,
  isPermanentFailure,
  reloadConfig,
  reloadStatus,
  requestOutcomeUnknown,
  type ProtectionLossImpact,
} from "@/lib/api"
import {
  deferred,
  json,
  operatorResponse,
  renderApp,
  settle,
  signIn,
  useFakeController,
} from "./support/fake-controller"

const controller = useFakeController()

const impact = (overrides: Partial<ProtectionLossImpact> = {}): ProtectionLossImpact => ({
  ipv4: { addresses_added: "0", addresses_removed: "1024", customers_added: 0, customers_removed: 1 },
  ipv6: { addresses_added: "0", addresses_removed: "65536", customers_added: 0, customers_removed: 1 },
  customers: [
    { id: "cust-1", name: "Customer One" },
    { id: "cust-2", name: "Customer Two" },
  ],
  omitted: 2,
  ...overrides,
})

function refusal(digest: string, detail: ProtectionLossImpact, reason = "safelist entry covers a customer prefix"): Response {
  return json({
    code: "protection_loss_unconfirmed",
    error: "protection loss needs confirmation",
    details: { digest, reason, impact: detail },
  }, 409)
}

interface ProtectionBody {
  prefix?: string
  reason?: string
  confirm_protection_loss?: string
}

function parseBody(request: { body: string | null }): ProtectionBody {
  // SAFETY: these tests send the dashboard's own JSON request bodies.
  return JSON.parse(request.body ?? "{}") as ProtectionBody
}

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  controller.route("GET", "/v1/health/detail", () => json({
    status: "healthy",
    version: "0.30.0",
    pop: "edge-1",
    uptime_seconds: 3600,
    bgp_sessions: {},
    active_mitigations: 0,
    database: "connected",
    gobgp: { status: "connected" },
    auth_mode: "credentials",
  }))
  controller.route("GET", "/v1/stats", () => json({ total_active: 0, total_mitigations: 0, total_events: 0, pops: [] }))
  controller.route("GET", "/v1/safelist", () => json([]))
  controller.route("GET", "/v1/pops", () => json([]))
  controller.route("GET", "/v1/operators", () => json({ operators: [], count: 0 }))
  controller.route("GET", "/v1/config/settings", () => json({ settings: {}, loaded_at: "2026-12-22T08:00:00Z" }))
})

afterEach(cleanup)

describe("protection loss error details", () => {
  it("reads every required field and treats the refusal as a permanent refusal", () => {
    const parsed = new ApiError(409, JSON.stringify({
      code: "protection_loss_unconfirmed",
      error: "protection loss needs confirmation",
      details: { digest: "digest-1", reason: "inventory reload would remove most protection", impact: impact() },
    }))

    expect(parsed.protectionLoss).toStrictEqual({
      digest: "digest-1",
      reason: "inventory reload would remove most protection",
      impact: impact(),
    })
    expect(apiErrorRefused(parsed)).toBe(true)
    expect(isPermanentFailure(parsed)).toBe(true)
    expect(requestOutcomeUnknown(parsed)).toBe(false)
  })

  it.each([
    ["missing digest", { digest: "", reason: "reason", impact: impact() }],
    ["missing reason", { digest: "d1", impact: impact() }],
    ["missing impact", { digest: "d1", reason: "reason" }],
    ["missing ipv6", { digest: "d1", reason: "reason", impact: { ipv4: impact().ipv4, customers: [], omitted: 0 } }],
    ["non-decimal address count", { digest: "d1", reason: "reason", impact: impact({ ipv4: { ...impact().ipv4, addresses_removed: "-1" } }) }],
    ["negative customer count", { digest: "d1", reason: "reason", impact: impact({ ipv4: { ...impact().ipv4, customers_removed: -1 } }) }],
    ["missing omitted", { digest: "d1", reason: "reason", impact: { ipv4: impact().ipv4, ipv6: impact().ipv6, customers: [] } }],
    ["malformed customer", { digest: "d1", reason: "reason", impact: { ...impact(), customers: [{ id: "cust-1", name: 7 }] } }],
  ])("leaves no confirmable preview for %s", (_name, details) => {
    const parsed = new ApiError(409, JSON.stringify({
      code: "protection_loss_unconfirmed",
      error: "protection loss needs confirmation",
      details,
    }))

    expect(parsed.code).toBe("protection_loss_unconfirmed")
    expect(parsed.protectionLoss).toBeNull()
  })

  it("does not expose impact fields on another error code", () => {
    const parsed = new ApiError(409, JSON.stringify({
      code: "conflict",
      error: "conflict",
      details: { digest: "d1", reason: "reason", impact: impact() },
    }))

    expect(parsed.protectionLoss).toBeNull()
  })
})

describe("protection loss request bodies", () => {
  it("sends no reload body until confirmed, then sends only the digest", async () => {
    controller.route("POST", "/v1/config/reload", () => json({
      reloaded: ["inventory"],
      restart_required: [],
      protection: impact(),
      timestamp: "2026-12-22T08:00:00Z",
    }))

    const unconfirmed = await reloadConfig()
    const confirmed = await reloadConfig({ confirmProtectionLoss: "reload-digest" })
    const calls = controller.calls("POST", "/v1/config/reload")

    expect(calls).toHaveLength(2)
    expect(calls[0].body).toBeNull()
    expect(parseBody(calls[1])).toStrictEqual({ confirm_protection_loss: "reload-digest" })
    expect(unconfirmed.protection).toStrictEqual(impact())
    expect(confirmed.protection).toStrictEqual(impact())
  })

  it("ignores a malformed protection block on a successful reload", async () => {
    controller.route("POST", "/v1/config/reload", () => json({
      reloaded: ["inventory"],
      restart_required: [],
      protection: { ...impact(), omitted: "two" },
      timestamp: "2026-12-22T08:00:00Z",
    }))

    const outcome = await reloadConfig()

    expect(outcome.protection).toBeUndefined()
    expect(reloadStatus(outcome).text).toBe("Configuration reloaded")
  })

  it("reports both families and every added and removed count in reload status", () => {
    const status = reloadStatus({
      reloaded: ["inventory"],
      restart_required: [],
      protection: impact(),
      timestamp: "2026-12-22T08:00:00Z",
    })

    expect(status.tone).toBe("ok")
    expect(status.text).toContain("IPv4: addresses added 0, addresses removed 1024, customers added 0, customers removed 1")
    expect(status.text).toContain("IPv6: addresses added 0, addresses removed 65536, customers added 0, customers removed 1")
  })
})

describe("safelist protection loss confirmation", () => {
  async function addSafelist(prefix: string) {
    fireEvent.change(await screen.findByRole("textbox", { name: "Safelist prefix" }), { target: { value: prefix } })
    fireEvent.click(screen.getByRole("button", { name: "Add" }))
  }

  it("shows the preview, sends the digest after confirmation, and renders hostile names as text", async () => {
    const hostile = "<img src=x onerror=alert(1)>"
    const preview = impact({
      customers: [
        { id: "cust-z", name: hostile },
        { id: "cust-a", name: "<b>not markup</b>" },
      ],
      omitted: 3,
    })
    let confirmed: string | null = null
    controller.route("POST", "/v1/safelist", (request) => {
      const body = parseBody(request)

      if (typeof body.confirm_protection_loss !== "string") {
        return refusal("add-digest-1", preview, `<script>alert(1)</script> ${"r".repeat(80)}`)
      }

      confirmed = body.confirm_protection_loss

      return json({ withdrawn_mitigation_ids: [] }, 201)
    })
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("203.0.113.0/24")

    const dialog = await screen.findByRole("dialog", { name: "Confirm protection loss" })
    const region = within(dialog).getByRole("region", { name: "Protection loss impact" })

    expect(region).toHaveTextContent("1024")
    expect(region).toHaveTextContent("65536")
    expect(region).toHaveTextContent(hostile)
    expect(region).toHaveTextContent("<b>not markup</b>")
    expect(region).toHaveTextContent("3 more affected customers not shown.")
    expect(within(dialog).getByText(`<script>alert(1)</script> ${"r".repeat(80)}`)).toBeVisible()
    expect(dialog.querySelector("img, script, b")).toBeNull()
    expect(confirmed).toBeNull()
    expect(controller.calls("POST", "/v1/safelist")).toHaveLength(1)

    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm add" }))
    await waitFor(() => expect(confirmed).toBe("add-digest-1"))
    expect(parseBody(controller.calls("POST", "/v1/safelist")[1])).toStrictEqual({
      prefix: "203.0.113.0/24",
      reason: "",
      confirm_protection_loss: "add-digest-1",
    })
    expect(await screen.findByText("Added 203.0.113.0/24 to safelist.")).toBeVisible()
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  })

  it("shows a new preview after a stale digest and waits for another click", async () => {
    const second = impact({
      ipv4: { addresses_added: "0", addresses_removed: "4096", customers_added: 0, customers_removed: 2 },
      customers: [{ id: "cust-2", name: "Second Customer" }],
      omitted: 0,
    })
    const seen: ProtectionBody[] = []
    controller.route("POST", "/v1/safelist", (request) => {
      const body = parseBody(request)
      seen.push(body)

      if (seen.length === 1) return refusal("first-digest", impact())
      if (seen.length === 2) return refusal("second-digest", second, "the safelist changed while confirming")

      return json({ withdrawn_mitigation_ids: [] }, 201)
    })
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("203.0.113.0/24")

    let dialog = await screen.findByRole("dialog", { name: "Confirm protection loss" })
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm add" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/safelist")).toHaveLength(2))

    dialog = await screen.findByRole("dialog", { name: "Confirm protection loss" })
    expect(within(dialog).getByRole("status")).toHaveTextContent("changed before it was confirmed")
    expect(within(dialog).getByRole("region", { name: "Protection loss impact" })).toHaveTextContent("4096")
    expect(within(dialog).getByText(/Second Customer/)).toBeVisible()
    expect(seen[1]).toMatchObject({ confirm_protection_loss: "first-digest" })
    await settle()
    expect(controller.calls("POST", "/v1/safelist")).toHaveLength(2)

    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm add" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/safelist")).toHaveLength(3))
    expect(seen[2]).toMatchObject({ confirm_protection_loss: "second-digest" })
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  })

  it.each(["0.0.0.0/0", "::/0"])("refuses %s and keeps the prefix on cancel", async (prefix) => {
    controller.route("POST", "/v1/safelist", () => refusal("add-digest", impact(), "whole_prefix"))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist(prefix)

    const dialog = await screen.findByRole("dialog", { name: "Confirm protection loss" })
    expect(dialog).toHaveTextContent("default route")
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }))

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(controller.calls("POST", "/v1/safelist").map(parseBody)).toStrictEqual([{ prefix, reason: "" }])
    expect(screen.getByRole("textbox", { name: "Safelist prefix" })).toHaveValue(prefix)
  })

  it("shows the ordinary error instead of a dialog when the refusal details are incomplete", async () => {
    controller.route("POST", "/v1/safelist", () => json({
      code: "protection_loss_unconfirmed",
      error: "protection loss needs confirmation",
      details: { digest: "digest", reason: "reason" },
    }, 409))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("203.0.113.0/24")

    expect(await screen.findByText("protection loss needs confirmation")).toBeVisible()
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
  })
})

describe("reload protection loss confirmation", () => {
  it("confirms an admin reload, shows counts and samples, and sends the digest only on confirmation", async () => {
    let step = 0
    controller.route("POST", "/v1/config/reload", (request) => {
      step += 1

      if (step === 1) return refusal("reload-digest", impact(), "inventory reload would remove most protection")

      expect(parseBody(request)).toStrictEqual({ confirm_protection_loss: "reload-digest" })

      return json({
        reloaded: ["inventory"],
        restart_required: [],
        protection: impact(),
        timestamp: "2026-12-22T08:00:00Z",
      })
    })
    renderApp(<AdminPage />, { url: "/admin" })
    fireEvent.click(await screen.findByRole("button", { name: "Reload configuration" }))

    const dialog = await screen.findByRole("dialog", { name: "Confirm protection loss" })
    expect(within(dialog).getByText("inventory reload would remove most protection")).toBeVisible()
    expect(controller.calls("POST", "/v1/config/reload")[0].body).toBeNull()

    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm reload" }))
    await waitFor(() => expect(step).toBe(2))

    const status = await screen.findByText(/Configuration reloaded; IPv4: addresses added 0, addresses removed 1024/)
    expect(status).toHaveAttribute("role", "status")
    expect(status).toHaveTextContent("IPv6: addresses added 0, addresses removed 65536, customers added 0, customers removed 1")
    expect(screen.getByText(/Customer One/)).toBeVisible()
    expect(screen.getByText("2 more affected customers not shown.")).toBeVisible()
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  })

  it("shows a stale reload preview on the config page and waits for another click", async () => {
    const pending = deferred<Response>()
    const seen: ProtectionBody[] = []
    controller.route("POST", "/v1/config/reload", (request) => {
      const body = parseBody(request)
      seen.push(body)

      if (seen.length === 1) return refusal("reload-1", impact())
      if (seen.length === 2) {
        return refusal("reload-2", impact({
          ipv4: { addresses_added: "0", addresses_removed: "8192", customers_added: 0, customers_removed: 3 },
          customers: [{ id: "cust-3", name: "Third Customer" }],
          omitted: 0,
        }), "the inventory changed while confirming")
      }
      if (seen.length === 3) return pending.promise

      return json({ reloaded: [], restart_required: [], timestamp: "2026-12-22T08:00:00Z" })
    })
    renderApp(<ConfigPage />, { url: "/config" })
    fireEvent.click(await screen.findByRole("button", { name: "Reload" }))

    let dialog = await screen.findByRole("dialog", { name: "Confirm protection loss" })
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm reload" }))
    await waitFor(() => expect(seen).toHaveLength(2))

    dialog = await screen.findByRole("dialog", { name: "Confirm protection loss" })
    expect(within(dialog).getByRole("status")).toHaveTextContent("changed before it was confirmed")
    expect(within(dialog).getByRole("region", { name: "Protection loss impact" })).toHaveTextContent("8192")
    expect(within(dialog).getByText(/Third Customer/)).toBeVisible()
    expect(seen[1]).toMatchObject({ confirm_protection_loss: "reload-1" })
    await settle()
    expect(seen).toHaveLength(2)

    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm reload" }))
    await waitFor(() => expect(seen).toHaveLength(3))
    expect(seen[2]).toMatchObject({ confirm_protection_loss: "reload-2" })
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Confirming…" })).toBeDisabled())

    pending.resolve(json({
      reloaded: ["inventory"],
      restart_required: [],
      protection: impact({
        ipv4: { addresses_added: "0", addresses_removed: "512", customers_added: 0, customers_removed: 1 },
        ipv6: { addresses_added: "0", addresses_removed: "0", customers_added: 0, customers_removed: 0 },
        customers: [{ id: "cust-4", name: "Fourth Customer" }],
        omitted: 1,
      }),
      timestamp: "2026-12-22T08:00:00Z",
    }))
    const status = await screen.findByText(/Configuration reloaded; IPv4: addresses added 0, addresses removed 512/)
    expect(status).toHaveTextContent("IPv6: addresses added 0, addresses removed 0")
    expect(screen.getByText(/Fourth Customer/)).toBeVisible()
    expect(screen.getByText("1 more affected customer not shown.")).toBeVisible()
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  })
})
