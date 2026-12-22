import { cleanup, fireEvent, screen } from "@testing-library/react"
import { afterEach, beforeEach, expect, vi } from "vitest"
import type { CorrelationConfig } from "@/lib/api"
import { type FakeController, json, operatorResponse, signIn } from "./fake-controller"

const pointerApis = ["hasPointerCapture", "releasePointerCapture", "scrollIntoView"] as const
const originals = new Map(pointerApis.map((name) => [name, Object.getOwnPropertyDescriptor(Element.prototype, name)]))

const correlation: CorrelationConfig = {
  enabled: true, window_seconds: 60, min_sources: 1, confidence_threshold: 0.5,
  default_weight: 1, sources: {}, webhook_adapters: [],
}

export function setupConfigurationLabels(controller: FakeController) {
  beforeEach(() => {
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/config/correlation", () => json({ config: correlation, loaded_at: "2026-10-24T00:00:00Z", revision: "correlation-rev-1" }))

    for (const name of pointerApis) Object.defineProperty(Element.prototype, name, { configurable: true, value: vi.fn(() => false) })
  })

  afterEach(() => {
    cleanup()

    for (const [name, descriptor] of originals) {
      if (descriptor) Object.defineProperty(Element.prototype, name, descriptor)
      else Reflect.deleteProperty(Element.prototype, name)
    }
  })
}

export async function choose(trigger: HTMLElement, option: string) {
  fireEvent.keyDown(trigger, { key: "ArrowDown" })
  fireEvent.click(await screen.findByRole("option", { name: option }))
}

export function expectUniqueIds() {
  const ids = Array.from(document.querySelectorAll("[id]"), (element) => element.id)
  expect(new Set(ids).size).toBe(ids.length)
}
