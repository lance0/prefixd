import type { ReactElement } from "react"
import { waitFor } from "@testing-library/react"
import { expect } from "vitest"
import type { OperatorRole } from "@/lib/auth"
import { type FakeController, json, operatorResponse, renderApp, settle, signIn } from "./fake-controller"

// The controller's read gates: GET /v1/audit needs operator; operators and the corroborator cache need admin.
export const AUDIT = "/v1/audit"
export const OPERATORS = "/v1/operators"
export const CACHE = "/v1/signals/corroborator/cache"

const emptyAudit = { entries: [], count: 0, next_cursor: null, has_more: false }

export function roleGatedTools(controller: FakeController) {
  async function renderAs(role: OperatorRole, ui: ReactElement, url = "/") {
    signIn(controller, "credentials", operatorResponse(role))
    controller.route("GET", "/v1/events", () => json({ events: [], count: 0, next_cursor: null, has_more: false }))
    controller.route("GET", AUDIT, () => json(emptyAudit))
    controller.route("GET", OPERATORS, () => json({ operators: [], count: 0 }))
    controller.route("GET", CACHE, () => json({ total: 0, by_source: [], signals: [] }))
    renderApp(ui, { url })
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1))
    await settle()
    await settle()
  }

  return { renderAs }
}
