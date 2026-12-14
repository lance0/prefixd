import { act, cleanup, fireEvent, render, screen } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"
import { UpdateCheck } from "@/components/dashboard/update-check"
import type { JsonValue } from "@/lib/api"
import { RELEASE_API_URL, UPGRADE_GUIDE_RAW_URL, UPGRADE_GUIDE_URL } from "@/lib/update-check"

interface FetchCall {
  url: string
  init: RequestInit | undefined
}

function stubFetch(handler: (url: string, init: RequestInit | undefined) => Response | Promise<Response>): FetchCall[] {
  const calls: FetchCall[] = []

  vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)

    calls.push({ url, init })

    return Promise.resolve(handler(url, init))
  })

  return calls
}

function jsonResponse(value: JsonValue): Response {
  return new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } })
}

function releaseResponse(fields: { tag_name: string; draft?: boolean; prerelease?: boolean }): Response {
  return jsonResponse({ tag_name: fields.tag_name, draft: fields.draft ?? false, prerelease: fields.prerelease ?? false })
}

const GUIDE = ["### v0.29.0 → 0.29.1", "### v0.28.0 → 0.29.1"].join("\n")

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe("update check on Administration → Status", () => {
  it("does not contact GitHub until the operator asks", async () => {
    const calls = stubFetch(() => releaseResponse({ tag_name: "v0.29.1" }))

    render(<UpdateCheck currentVersion="0.29.0" />)

    const button = screen.getByRole("button", { name: "Check for updates" })
    const disclosure = screen.getByText(/Checks GitHub from this browser/)

    expect(button).toBeEnabled()
    expect(disclosure).toBeInTheDocument()
    expect(button).toHaveAttribute("aria-describedby", disclosure.id)

    await act(async () => {})

    expect(calls).toHaveLength(0)
  })

  it("shows both versions, safe links and the first documented step", async () => {
    const calls = stubFetch((url) => url === RELEASE_API_URL
      ? releaseResponse({ tag_name: "v0.29.1" })
      : new Response(GUIDE, { status: 200 }))

    render(<UpdateCheck currentVersion="0.28.0" />)
    fireEvent.click(screen.getByRole("button", { name: "Check for updates" }))

    expect(await screen.findByText("Update available")).toBeInTheDocument()
    expect(screen.getByText(/Running/)).toHaveTextContent("0.28.0")
    expect(screen.getByText(/latest published is/)).toHaveTextContent("0.29.1")

    const notes = screen.getByRole("link", { name: "Release notes for v0.29.1" })

    expect(notes).toHaveAttribute("href", "https://github.com/lance0/prefixd/releases/tag/v0.29.1")
    expect(notes).toHaveAttribute("target", "_blank")
    expect(notes).toHaveAttribute("rel", "noopener noreferrer")
    expect(notes).toHaveAttribute("referrerpolicy", "no-referrer")

    const guide = screen.getByRole("link", { name: "Upgrade guide: 0.28.0 → 0.29.1" })

    expect(guide).toHaveAttribute("href", `${UPGRADE_GUIDE_URL}#v0280--0291`)
    expect(guide).toHaveAttribute("target", "_blank")
    expect(guide).toHaveAttribute("rel", "noopener noreferrer")
    expect(guide).toHaveAttribute("referrerpolicy", "no-referrer")

    expect(calls[0]?.init).toMatchObject({ credentials: "omit", redirect: "error", referrerPolicy: "no-referrer" })
    expect(calls[0]?.init?.headers).toBeUndefined()
    expect(calls.map((call) => call.url)).toEqual([RELEASE_API_URL, UPGRADE_GUIDE_RAW_URL])
  })

  it("shows the general guide and manual review when only the guide cannot be read", async () => {
    stubFetch((url) => url === RELEASE_API_URL
      ? releaseResponse({ tag_name: "v0.29.1" })
      : new Response("", { status: 500 }))

    render(<UpdateCheck currentVersion="0.28.0" />)
    fireEvent.click(screen.getByRole("button", { name: "Check for updates" }))

    expect(await screen.findByText("Update available")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Upgrade guide" })).toHaveAttribute("href", UPGRADE_GUIDE_URL)
    expect(screen.getByText(/Review the guide manually/)).toBeInTheDocument()
  })

  it("reports a same version without calling it up to date or fetching the guide", async () => {
    const calls = stubFetch(() => releaseResponse({ tag_name: "v0.29.0" }))

    render(<UpdateCheck currentVersion="0.29.0" />)
    fireEvent.click(screen.getByRole("button", { name: "Check for updates" }))

    expect(await screen.findByText("Same version")).toBeInTheDocument()
    expect(screen.queryByText(/up to date/i)).toBeNull()
    expect(screen.getByText(/Matching version numbers do not identify a released build/)).toBeInTheDocument()
    expect(calls).toHaveLength(1)
  })

  it("reports a newer controller as ahead without suggesting a downgrade", async () => {
    stubFetch(() => releaseResponse({ tag_name: "v0.29.1" }))

    render(<UpdateCheck currentVersion="0.30.0" />)
    fireEvent.click(screen.getByRole("button", { name: "Check for updates" }))

    expect(await screen.findByText("Ahead of the latest release")).toBeInTheDocument()
    expect(screen.getByText(/No downgrade is suggested/)).toBeInTheDocument()
  })

  it("fails an invalid controller version explicitly and without a request", async () => {
    const calls = stubFetch(() => releaseResponse({ tag_name: "v0.29.1" }))

    render(<UpdateCheck currentVersion="dev" />)
    fireEvent.click(screen.getByRole("button", { name: "Check for updates" }))

    expect(await screen.findByText("Check failed")).toBeInTheDocument()
    expect(screen.getByText(/not a MAJOR.MINOR.PATCH release version/)).toBeInTheDocument()
    expect(calls).toHaveLength(0)
  })

  it("shows failed checks as a failure rather than a green update state", async () => {
    stubFetch(() => new Response("", { status: 429 }))

    render(<UpdateCheck currentVersion="0.29.0" />)
    fireEvent.click(screen.getByRole("button", { name: "Check for updates" }))

    const message = await screen.findByText(/rate-limited/)

    expect(screen.getByRole("status")).toContainElement(message)
    expect(screen.queryByText("Update available")).toBeNull()
    expect(screen.queryByText("Same version")).toBeNull()
  })

  it("clears a displayed result when the controller version changes", async () => {
    stubFetch((url) => url === RELEASE_API_URL
      ? releaseResponse({ tag_name: "v0.29.1" })
      : new Response(GUIDE, { status: 200 }))

    const { rerender } = render(<UpdateCheck currentVersion="0.28.0" />)

    fireEvent.click(screen.getByRole("button", { name: "Check for updates" }))
    expect(await screen.findByText("Update available")).toBeInTheDocument()

    rerender(<UpdateCheck currentVersion="0.29.0" />)

    expect(screen.queryByText("Update available")).toBeNull()
  })

  it("discards an in-flight result when the controller version changes", async () => {
    const response = Promise.withResolvers<Response>()
    const signals: AbortSignal[] = []

    const calls = stubFetch((_url, init) => {
      if (init?.signal) {
        signals.push(init.signal)
        init.signal.addEventListener("abort", () => response.reject(new DOMException("aborted", "AbortError")), { once: true })
      }

      return response.promise
    })

    const { rerender } = render(<UpdateCheck currentVersion="0.28.0" />)

    fireEvent.click(screen.getByRole("button", { name: "Check for updates" }))
    expect(calls).toHaveLength(1)

    rerender(<UpdateCheck currentVersion="0.29.0" />)

    expect(signals[0]?.aborted).toBe(true)

    await act(async () => {
      response.resolve(releaseResponse({ tag_name: "v0.29.1" }))
    })

    expect(screen.queryByText("Update available")).toBeNull()
    expect(calls).toHaveLength(1)
  })

  it("runs one check for repeated clicks", async () => {
    const response = Promise.withResolvers<Response>()

    const calls = stubFetch((_url, init) => {
      init?.signal?.addEventListener("abort", () => response.reject(new DOMException("aborted", "AbortError")), { once: true })

      return response.promise
    })

    render(<UpdateCheck currentVersion="0.29.0" />)

    const button = screen.getByRole("button", { name: "Check for updates" })

    fireEvent.click(button)
    fireEvent.click(button)

    expect(calls).toHaveLength(1)
    expect(button).toBeDisabled()

    await act(async () => {
      response.resolve(releaseResponse({ tag_name: "v0.29.0" }))
    })

    expect(await screen.findByText("Same version")).toBeInTheDocument()
  })
})
