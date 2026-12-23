// @vitest-environment node

import { describe, expect, it } from "vitest"
import { validateSourceConfig } from "@/components/dashboard/correlation/source-dialog"
import type { SourceConfig } from "@/lib/api"

function base(overrides: Partial<SourceConfig> = {}): SourceConfig {
  return {
    weight: 1.0,
    type: "detector",
    confidence_mapping: {},
    ...overrides,
  }
}

describe("validateSourceConfig", () => {
  it("accepts a plain primary source with no mode field", () => {
    expect(validateSourceConfig("fastnetmon", base())).toEqual([])
  })

  it("accepts a source with mode=primary and no dims", () => {
    expect(
      validateSourceConfig("fastnetmon", base({ mode: "primary", match_dimensions: [] }))
    ).toEqual([])
  })

  it("rejects a primary source with match_dimensions", () => {
    const errs = validateSourceConfig(
      "fastnetmon",
      base({ mode: "primary", match_dimensions: ["pop"] })
    )

    expect(errs.some((e) => e.includes("match_dimensions is only valid"))).toBe(true)
  })

  it("rejects a corroborating source with no match_dimensions", () => {
    const errs = validateSourceConfig(
      "router-cpu",
      base({ mode: "corroborating", match_dimensions: [] })
    )

    expect(errs.some((e) => e.includes("at least one match_dimension"))).toBe(true)
  })

  it("accepts a corroborating source with one match_dimension", () => {
    expect(
      validateSourceConfig(
        "router-cpu",
        base({ mode: "corroborating", match_dimensions: ["pop"] })
      )
    ).toEqual([])
  })

  it("accepts a corroborating source with multiple dimensions", () => {
    expect(
      validateSourceConfig(
        "router-cpu",
        base({
          mode: "corroborating",
          match_dimensions: ["pop", "customer_id", "interface"],
        })
      )
    ).toEqual([])
  })

  it("rejects a blank name", () => {
    const errs = validateSourceConfig("   ", base())
    expect(errs).toContain("Source name is required")
  })

  it("rejects a negative weight", () => {
    const errs = validateSourceConfig("fastnetmon", base({ weight: -0.1 }))
    expect(errs.some((e) => e.includes("non-negative"))).toBe(true)
  })

  it("rejects NaN weight", () => {
    const errs = validateSourceConfig("fastnetmon", base({ weight: Number.NaN }))
    expect(errs.some((e) => e.includes("non-negative"))).toBe(true)
  })

  it("accepts a heartbeat watch at the controller bounds", () => {
    for (const gap of [60, 86_400]) {
      expect(validateSourceConfig("fastnetmon", base({ heartbeat_interval_seconds: gap }), "credentials")).toEqual([])
      expect(validateSourceConfig("watchdog", base({ heartbeat_interval_seconds: gap, heartbeat_traffic: true }), "credentials")).toEqual([])
    }
  })

  it("rejects a heartbeat gap below, above or between whole seconds", () => {
    for (const gap of [0, 59, 86_401, 60.5, Number.NaN]) {
      const errs = validateSourceConfig("fastnetmon", base({ heartbeat_interval_seconds: gap }))
      expect(errs).toEqual(["heartbeat_interval_seconds must be a whole number from 60 to 86400 seconds"])
    }
  })

  it("rejects a traffic expectation without a gap and accepts an off flag without a gap", () => {
    expect(validateSourceConfig("fastnetmon", base({ heartbeat_traffic: true }))).toEqual(["heartbeat_traffic requires heartbeat_interval_seconds"])
    expect(validateSourceConfig("fastnetmon", base({ heartbeat_traffic: false }))).toEqual([])
    expect(validateSourceConfig("fastnetmon", base({ heartbeat_interval_seconds: 60, heartbeat_traffic: false }))).toEqual([])
  })

  it("requires a token source name only when a heartbeat watch is set", () => {
    for (const name of ["_lead", "Upper", "dot.ted", "s".repeat(65)]) {
      const errs = validateSourceConfig(name, base({ heartbeat_interval_seconds: 60 }))
      expect(errs).toEqual(["heartbeat watch source name must match ^[a-z0-9][a-z0-9_-]{0,63}$, the token source pattern"])
      expect(validateSourceConfig(name, base({ weight: 2 }))).toEqual([])
    }

    for (const name of ["fastnetmon", "a_b-1", "s".repeat(64)]) {
      expect(validateSourceConfig(name, base({ heartbeat_interval_seconds: 60 }))).toEqual([])
    }
  })

  it("requires credentials authentication only when a heartbeat watch is set", () => {
    for (const mode of ["none", "mtls", "future"]) {
      expect(validateSourceConfig("fastnetmon", base({ heartbeat_interval_seconds: 60 }), mode)).toEqual([
        `Heartbeat watch needs http.auth.mode credentials; mode ${mode} supplies no detector identity`,
      ])
      expect(validateSourceConfig("fastnetmon", base({ weight: 2 }), mode)).toEqual([])
    }

    expect(validateSourceConfig("fastnetmon", base({ heartbeat_interval_seconds: 60 }), "credentials")).toEqual([])
    expect(validateSourceConfig("fastnetmon", base({ heartbeat_interval_seconds: 60 }))).toEqual([])
  })
})
