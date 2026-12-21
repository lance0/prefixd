import { Suspense, type ReactElement } from "react"
import { act, fireEvent, screen, waitFor } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import SignalGroupDetailPage from "@/app/(dashboard)/correlation/groups/[id]/page"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import LoginPage from "@/app/login/page"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import { AuditLogContentLive } from "@/components/dashboard/audit-log-content-live"
import { CacheTab } from "@/components/dashboard/correlation/cache-tab"
import { ConfigTab } from "@/components/dashboard/correlation/config-tab"
import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { SignalsTab } from "@/components/dashboard/correlation/signals-tab"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { MitigationTimeline } from "@/components/dashboard/mitigation-timeline"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import { NotificationPreferencesPanel } from "@/components/dashboard/notification-preferences"
import type { Mitigation } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const mitigation: Mitigation = {
  mitigation_id: "1edfe148-cd2b-4d39-a190-fce21092549e", status: "active", customer_id: null, service_id: null,
  pop: "test", victim_ip: "203.0.113.10", vector: "udp_flood", action_type: "police", rate_bps: 8_000_000,
  dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53], created_at: "2026-12-21T00:00:00Z",
  updated_at: "2026-12-21T00:00:00Z", expires_at: "2026-12-21T01:00:00Z", withdrawn_at: null,
  triggering_event_id: "event-1", last_event_id: "event-1", acknowledged_at: null, acknowledged_by: null, scope_hash: "scope", reason: "test",
}

const READS = [
  "/v1/health/detail", "/v1/stats", "/v1/pops", "/v1/safelist", "/v1/operators", "/v1/sso-accounts", "/v1/tokens", "/v1/events",
  "/v1/audit", "/v1/mitigations", `/v1/mitigations/${mitigation.mitigation_id}`, "/v1/signal-groups", "/v1/signal-groups/group-1",
  "/v1/ip/203.0.113.10/history", "/v1/config/alerting", "/v1/config/correlation", "/v1/config/playbooks", "/v1/preferences",
  "/v1/signals/corroborator/cache", "/v1/config/inventory", "/v1/speaker/routes", "/v1/diversions",
]

beforeEach(() => { vi.stubGlobal("matchMedia", () => ({ matches: false, addEventListener() {}, removeEventListener() {} })) })

afterEach(() => { vi.unstubAllGlobals() })

/** Holds every read, so the test decides when each one fails. */
function holdReads(extra: string[] = []) {
  const held = new Set<(response: Response) => void>()

  for (const path of [...READS, ...extra]) {
    controller.route("GET", path, () => {
      const { promise, resolve } = deferred<Response>()
      held.add(resolve)

      return promise
    })
  }

  return {
    waiting: () => held.size,
    async failAll() {
      const resolves = [...held]
      held.clear()
      await act(async () => { resolves.forEach((resolve) => resolve(failure(503))) })
    },
  }
}

const loading = () => screen.queryAllByRole("status").filter((status) => /^(loading|checking)/i.test(status.getAttribute("aria-label") ?? status.textContent ?? ""))

const page = (children: ReactElement) => <Suspense fallback={<p>Opening</p>}>{children}</Suspense>

/** Each view, how many of its panels start in their loading state, and its URL. */
const views: [string, number, () => ReactElement, string?][] = [
  ["admin status", 5, () => <AdminPage />, "/admin"],
  ["admin safelist", 1, () => <AdminPage />, "/admin?tab=safelist"],
  ["admin users and directory accounts", 2, () => <AdminPage />, "/admin?tab=users"],
  ["admin API tokens", 1, () => <AdminPage />, "/admin?tab=tokens"],
  ["mitigation detail", 1, () => page(<MitigationDetailPage params={Promise.resolve({ id: mitigation.mitigation_id })} />)],
  ["signal group detail", 1, () => page(<SignalGroupDetailPage params={Promise.resolve({ id: "group-1" })} />)],
  ["alerting configuration", 1, () => <AlertingConfigPanel />],
  ["corroborator cache", 1, () => <CacheTab />],
  ["correlation settings, adapters and overrides", 3, () => <ConfigTab />],
  ["signal groups", 1, () => <GroupsTab />],
  ["signal sources and recent groups", 2, () => <SignalsTab />],
  ["notification preferences", 1, () => <NotificationPreferencesPanel />],
  ["mitigation timeline", 1, () => <MitigationTimeline mitigation={mitigation} now={0} />],
  ["audit log", 1, () => <AuditLogContentLive />],
  ["events", 1, () => <EventsContentLive />],
  ["mitigations", 1, () => <MitigationsContentLive />],
]

describe("a panel whose retry fails again", { timeout: 15_000 }, () => {
  it.each(views)("keeps its error and focused Retry button: %s", async (_name, panels, view, url = "/") => {
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/health", () => json({ status: "ok", auth_mode: "credentials", oidc_enabled: true }))
    const reads = holdReads()
    // Awaited so a page's params promise resolves.
    const { mutate } = await act(async () => renderApp(view(), { url }))

    await waitFor(() => expect(loading()).toHaveLength(panels))
    expect(screen.queryByRole("button", { name: /^Retry/ })).not.toBeInTheDocument()

    while (reads.waiting() > 0) await reads.failAll()

    await waitFor(() => expect(loading()).toHaveLength(0))
    const alerts = screen.getAllByRole("alert").filter((alert) => alert.textContent)
    const texts = alerts.map((alert) => alert.textContent)
    const buttons = screen.getAllByRole("button", { name: /^(Retry|Refresh)/ })

    for (const button of buttons) {
      button.focus()

      // The same request a background retry sends, for every key including paginated ones.
      await act(async () => { void mutate()(() => true) })

      if (button.textContent?.startsWith("Retry")) fireEvent.click(button)
      await waitFor(() => expect(reads.waiting()).toBeGreaterThan(0))

      for (const phase of ["pending", "failed"]) {
        if (phase === "failed") while (reads.waiting() > 0) await reads.failAll()
        expect(loading()).toHaveLength(0)
        expect(button).toHaveFocus()
        expect(button).toBeEnabled()
        // The same nodes with the same text: nothing is announced again.
        expect(screen.getAllByRole("alert").filter((alert) => alert.textContent)).toEqual(alerts)
        expect(alerts.map((alert) => alert.textContent)).toEqual(texts)
      }
    }
  })

  it("keeps the IP history error, which has no Retry button", async () => {
    signIn(controller, "credentials", operatorResponse("admin"))
    const reads = holdReads()
    const { mutate } = renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10" })
    await waitFor(() => expect(loading()).toHaveLength(1))

    while (reads.waiting() > 0) await reads.failAll()

    const alert = await screen.findByRole("alert")
    expect(loading()).toHaveLength(0)

    await act(async () => { void mutate()(() => true) })
    expect(reads.waiting()).toBeGreaterThan(0)
    expect(screen.getByRole("alert")).toBe(alert)
    expect(loading()).toHaveLength(0)
  })

  it("keeps the login page's explanation while the mode is retried", async () => {
    controller.route("GET", "/v1/auth/me", () => failure(401))
    const reads = holdReads(["/v1/health"])
    const { mutate } = renderApp(<LoginPage />)
    await waitFor(() => expect(loading()).toHaveLength(1))

    while (reads.waiting() > 0) await reads.failAll()

    const text = "Unable to determine authentication mode. Reload to try again."
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(text))

    await act(async () => { void mutate()(() => true) })
    expect(reads.waiting()).toBeGreaterThan(0)
    expect(screen.getByRole("status")).toHaveTextContent(text)
  })

  it("replaces the error with the data once a retry succeeds", async () => {
    signIn(controller, "credentials", operatorResponse("admin"))
    const reads = holdReads()
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await waitFor(() => expect(loading()).toHaveLength(1))

    while (reads.waiting() > 0) await reads.failAll()

    expect(await screen.findByText("Unable to load the safelist")).toBeInTheDocument()

    controller.route("GET", "/v1/safelist", () => json([{
      prefix: "198.51.100.1/32", reason: "loopback", added_by: "alice", added_at: "2026-12-21T00:00:00Z", expires_at: null,
    }]))
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    expect(await screen.findByText("198.51.100.1/32")).toBeInTheDocument()
    expect(screen.queryByText("Unable to load the safelist")).not.toBeInTheDocument()
  })
})
