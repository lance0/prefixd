import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, describe, expect, it } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import type { ProtectionLossImpact } from "@/lib/api"
import {
  confirmSaveReview,
  inToast,
  json,
  renderApp,
  settle,
  useFakeController,
} from "./support/fake-controller"
import { ALERTING, installConfigDrafts } from "./support/config-drafts"
import { editDestination } from "./support/detectors"
import { windowWidth } from "./support/list-page"

const controller = useFakeController()

installConfigDrafts(controller, () => {})

afterEach(cleanup)

const impact = (overrides: Partial<ProtectionLossImpact> = {}): ProtectionLossImpact => ({
  ipv4: { addresses_added: "0", addresses_removed: "1024", customers_added: 0, customers_removed: 1 },
  ipv6: { addresses_added: "0", addresses_removed: "0", customers_added: 0, customers_removed: 0 },
  customers: [{ id: "cust-1", name: "Customer One" }],
  omitted: 0,
  ...overrides,
})

function refusal(digest: string, detail: ProtectionLossImpact, reason = "inventory reload would remove most protection", stale = false): Response {
  return json({
    code: "protection_loss_unconfirmed",
    error: "protection loss needs confirmation",
    details: { digest, reason, stale, impact: detail },
  }, 409)
}

interface ProtectionBody {
  confirm_protection_loss?: string
}

function parseBody(request: { body: string | null }): ProtectionBody {
  // SAFETY: this test parses the dashboard's own JSON request body.
  return JSON.parse(request.body ?? "{}") as ProtectionBody
}

describe("config draft reload protection loss", () => {
  it("asks before reloading a draft, shows a stale preview, and surfaces the counts after confirming", async () => {
    const seen: ProtectionBody[] = []
    const newImpact = impact({
      ipv4: { addresses_added: "0", addresses_removed: "2048", customers_added: 0, customers_removed: 2 },
      customers: [{ id: "cust-2", name: "Second Customer" }],
    })
    const finalImpact = impact({
      ipv4: { addresses_added: "0", addresses_removed: "512", customers_added: 0, customers_removed: 1 },
      customers: [{ id: "cust-3", name: "Final Customer" }],
      omitted: 1,
    })
    controller.route("POST", "/v1/config/reload", (request) => {
      const body = parseBody(request)
      seen.push(body)

      if (seen.length === 1) return refusal("draft-1", impact())
      if (seen.length === 2) return refusal("draft-2", newImpact, "coverage_loss", true)

      return json({
        reloaded: ["inventory"],
        restart_required: [],
        protection: finalImpact,
        timestamp: "2026-12-22T08:00:00Z",
      })
    })
    controller.route("PUT", ALERTING, () => json({
      code: "conflict_config_revision",
      error: "configuration changed",
      details: { reason: "file_changed" },
    }, 409))
    windowWidth(1440)
    renderApp(<ConfigPage />, { url: "/config?tab=alerting" })
    await editDestination("slack-1")
    fireEvent.change(screen.getByLabelText("Channel (legacy only)"), { target: { value: "#mine" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    confirmSaveReview()
    expect(await screen.findByText("This configuration file was edited on disk.")).toBeVisible()

    fireEvent.click(screen.getByRole("button", { name: "Reload configuration" }))
    let dialog = await screen.findByRole("dialog", { name: "Confirm protection loss" })
    expect(within(dialog).getByText("inventory reload would remove most protection")).toBeVisible()
    expect(seen[0]).toStrictEqual({})
    expect(controller.calls("POST", "/v1/config/reload")[0].body).toBeNull()

    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm reload" }))
    await waitFor(() => expect(seen).toHaveLength(2))
    dialog = await screen.findByRole("dialog", { name: "Confirm protection loss" })
    expect(within(dialog).getByRole("status")).toHaveTextContent("proposal or baseline changed since the last review")
    expect(dialog).toHaveTextContent("At least 10% of eligible addresses or customers in one address family would lose protection.")
    expect(dialog).toHaveTextContent("To apply the other edited files, restore inventory.yaml and reload again.")
    expect(within(dialog).getByRole("region", { name: "Protection loss impact" })).toHaveTextContent("2048")
    expect(seen[1]).toStrictEqual({ confirm_protection_loss: "draft-1" })
    await settle()
    expect(seen).toHaveLength(2)

    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm reload" }))
    await waitFor(() => expect(seen).toHaveLength(3))
    expect(seen[2]).toStrictEqual({ confirm_protection_loss: "draft-2" })
    expect(await screen.findByText(/Configuration reloaded; IPv4: addresses added 0, addresses removed 512/, inToast)).toBeVisible()
    expect(screen.getByText(/Final Customer/, inToast)).toBeVisible()
    expect(screen.getByText(/1 more affected customer not shown/, inToast)).toBeVisible()
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(screen.queryByText("This configuration file was edited on disk.")).not.toBeInTheDocument()
  })
})
