import { act, cleanup, renderHook, waitFor } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"
import { useEvents, useMitigation, useMitigations, useSignalGroupDetail, useSpeakerRoutes } from "@/hooks/use-api"
import { appWrapper, json, settle, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const wrapper = () => appWrapper({ withoutAuth: true })

function query(method: string, path: string) {
  return controller.calls(method, path).map((request) => Object.fromEntries(request.query))
}

describe("real API hooks", () => {
  afterEach(() => {
    cleanup()
    vi.useRealTimers()
  })

  it("polls local speaker routes through the real API client every five seconds", async () => {
    controller.route("GET", "/v1/speaker/routes", () => json({ backend: "gobgp", read_at: "2026-10-18T11:59:30Z", observation_scope: "accepted_local_flow_spec_rib", routes: [] }))
    vi.useFakeTimers()

    const { result } = renderHook(() => {
      const { data } = useSpeakerRoutes()

      return { data }
    }, wrapper())

    await act(() => vi.advanceTimersByTimeAsync(0))
    expect(controller.calls("GET", "/v1/speaker/routes")).toHaveLength(1)
    await act(() => vi.advanceTimersByTimeAsync(4999))
    expect(result.current.data?.backend).toBe("gobgp")
    expect(controller.calls("GET", "/v1/speaker/routes")).toHaveLength(1)
    await act(() => vi.advanceTimersByTimeAsync(1))
    expect(controller.calls("GET", "/v1/speaker/routes")).toHaveLength(2)
  })

  it("polls mitigations only when the five-second refresh clock advances", async () => {
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [], count: 0, next_cursor: null, has_more: false }))
    vi.useFakeTimers()
    const view = renderHook(() => useMitigations(), wrapper())

    try {
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(1)
      await act(() => vi.advanceTimersByTimeAsync(4999))
      expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(1)
      await act(() => vi.advanceTimersByTimeAsync(1))
      expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(2)
    } finally {
      view.unmount()
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })

  it("forwards mitigation filters to the API", async () => {
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [], count: 0, next_cursor: null, has_more: false }))
    const filters = { status: ["active"], customer_id: "customer-a", limit: 10 }
    renderHook(() => useMitigations(filters), wrapper())
    await waitFor(() => expect(query("GET", "/v1/mitigations")).toEqual([{ status: "active", customer_id: "customer-a", limit: "10" }]))
  })

  it("forwards event filters to the API", async () => {
    controller.route("GET", "/v1/events", () => json({ events: [], count: 0, next_cursor: null, has_more: false }))
    const filters = { limit: 10, cursor: "event-cursor", q: "Β%", source: "All", vector: "udp_flood" }
    renderHook(() => useEvents(filters), wrapper())
    await waitFor(() => expect(query("GET", "/v1/events")).toEqual([{ limit: "10", cursor: "event-cursor", q: "Β%", source: "All", vector: "udp_flood" }]))
  })

  it("does not fetch detail records without an identifier", async () => {
    const { result } = renderHook(() => ({ mitigation: useMitigation(null), group: useSignalGroupDetail(null) }), wrapper())
    await settle()
    expect(result.current.mitigation.isLoading).toBe(false)
    expect(result.current.group.isLoading).toBe(false)
    expect(controller.requests).toEqual([])
  })
})
