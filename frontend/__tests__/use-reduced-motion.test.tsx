import { renderHook } from "@testing-library/react"
import { afterEach, expect, it, vi } from "vitest"
import { useReducedMotion } from "@/hooks/use-reduced-motion"

afterEach(() => vi.unstubAllGlobals())

it("knows the preference on the first render", () => {
  vi.stubGlobal("matchMedia", vi.fn(() => ({ matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })))
  const seen: boolean[] = []
  renderHook(() => seen.push(useReducedMotion()))

  expect(seen[0]).toBe(true)
})
