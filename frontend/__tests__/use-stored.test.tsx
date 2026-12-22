import { act, renderHook } from "@testing-library/react"
import { afterEach, expect, it, vi } from "vitest"
import { useStored } from "@/hooks/use-stored"

afterEach(() => {
  vi.restoreAllMocks()
  localStorage.clear()
})

it("holds a choice for the visit when it cannot be stored over an older one, and follows other tabs after that", () => {
  localStorage.setItem("menu", "full")
  const { result } = renderHook(() => useStored("menu"))
  const write = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new DOMException("full", "QuotaExceededError") })
  act(() => result.current[1]("icons"))
  expect(result.current[0]).toBe("icons")

  write.mockRestore()
  act(() => result.current[1]("icons"))
  act(() => {
    localStorage.setItem("menu", "full")
    window.dispatchEvent(new StorageEvent("storage", { key: "menu" }))
  })
  expect(result.current[0]).toBe("full")
})
