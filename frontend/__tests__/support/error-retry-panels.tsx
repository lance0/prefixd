import { Suspense, type ReactElement } from "react"
import { act, fireEvent, screen, waitFor } from "@testing-library/react"
import { afterEach, beforeEach, expect, vi } from "vitest"
import type { Mitigation } from "@/lib/api"
import {
  deferred, failure, type FakeController, json, operatorResponse, renderApp, signIn,
} from "./fake-controller"

export const mitigation: Mitigation = {
  mitigation_id: "1edfe148-cd2b-4d39-a190-fce21092549e", status: "active", customer_id: null, service_id: null,
  pop: "test", victim_ip: "203.0.113.10", vector: "udp_flood", action_type: "police", rate_bps: 8_000_000,
  dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53], created_at: "2026-12-21T00:00:00Z",
  updated_at: "2026-12-21T00:00:00Z", expires_at: "2026-12-21T01:00:00Z", withdrawn_at: null,
  triggering_event_id: "event-1", last_event_id: "event-1", acknowledged_at: null, acknowledged_by: null, scope_hash: "scope", reason: "test",
}

export const READS = [
  "/v1/health/detail", "/v1/stats", "/v1/pops", "/v1/safelist", "/v1/operators", "/v1/sso-accounts", "/v1/tokens", "/v1/events",
  "/v1/audit", "/v1/mitigations", `/v1/mitigations/${mitigation.mitigation_id}`, "/v1/signal-groups", "/v1/signal-groups/group-1",
  "/v1/ip/203.0.113.10/history", "/v1/config/alerting", "/v1/config/correlation", "/v1/config/playbooks", "/v1/preferences",
  "/v1/signals/corroborator/cache", "/v1/config/inventory", "/v1/speaker/routes", "/v1/diversions",
]

export function installErrorRetryEnvironment() {
  beforeEach(() => { vi.stubGlobal("matchMedia", () => ({ matches: false, addEventListener() {}, removeEventListener() {} })) })

  afterEach(() => { vi.unstubAllGlobals() })
}

/** Holds every read, so the test decides when each one fails. */
export function holdReads(controller: FakeController, extra: string[] = []) {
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

export const loading = () => screen.queryAllByRole("status").filter((status) => /^(loading|checking)/i.test(status.getAttribute("aria-label") ?? status.textContent ?? ""))

export const page = (children: ReactElement) => <Suspense fallback={<p>Opening</p>}>{children}</Suspense>

export async function runRetryPanelTest(controller: FakeController, _name: string, panels: number, view: () => ReactElement, url = "/") {
  signIn(controller, "credentials", operatorResponse("admin"))
  controller.route("GET", "/v1/health", () => json({ status: "ok", auth_mode: "credentials", oidc_enabled: true }))
  const reads = holdReads(controller)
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
}
