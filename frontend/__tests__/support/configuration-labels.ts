import { cleanup } from "@testing-library/react"
import { afterEach, beforeEach, expect } from "vitest"
import type { CorrelationConfig } from "@/lib/api"
import { type FakeController, json, operatorResponse, signIn } from "./fake-controller"

const correlation: CorrelationConfig = {
  enabled: true, window_seconds: 60, min_sources: 1, confidence_threshold: 0.5,
  default_weight: 1, sources: {}, webhook_adapters: [],
}

export function setupConfigurationLabels(controller: FakeController) {
  beforeEach(() => {
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/config/correlation", () => json({ config: correlation, loaded_at: "2026-10-24T00:00:00Z", revision: "correlation-rev-1" }))
  })

  afterEach(() => {
    cleanup()
  })
}

export function expectUniqueIds() {
  const ids = Array.from(document.querySelectorAll("[id]"), (element) => element.id)
  expect(new Set(ids).size).toBe(ids.length)
}
