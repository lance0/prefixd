import { fireEvent, screen } from "@testing-library/react"
import { expect } from "vitest"
import { type FakeController, json } from "./fake-controller"

export const restartRequired = "Reloaded; restart required for http.listen, timers.reconciliation_interval_seconds"
export const invalid = "Reload failed: prefixd.yaml is invalid; running configuration unchanged; see controller log"

export async function reload(controller: FakeController, button: string, response: Response, expected: string) {
  controller.route("POST", "/v1/config/reload", () => response)
  fireEvent.click(await screen.findByRole("button", { name: button }))

  return screen.findByText(expected)
}

/** Before the controller returned a body, both pages reported success or a bare "Reload failed". */
export async function expectReloadStatus(controller: FakeController, button: string) {
  const warning = await reload(controller, button, json({
    reloaded: ["inventory", "playbooks"],
    restart_required: ["http.listen", "timers.reconciliation_interval_seconds"],
    timestamp: "2026-11-14T00:00:00Z",
  }), restartRequired)

  expect(warning).toHaveAttribute("role", "status")
  expect(warning).toHaveClass("text-warning")

  const failure = await reload(controller, button, json({
    code: "config_invalid",
    error: "reload failed: prefixd.yaml is invalid; running configuration unchanged; see controller log",
  }, 422), invalid)

  expect(failure).toHaveAttribute("role", "status")
  expect(failure).toHaveClass("text-destructive")
  expect(screen.queryByText(restartRequired)).toBeNull()
}
