import { renderHook } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import type { KeyedMutator } from "swr"
import { useConfigRevision } from "@/hooks/use-config-revision"

interface Server {
  revision: string
  value: string
}

const mutate: KeyedMutator<Server> = async () => undefined
const extract = (server: Server) => server
const equals = (a: Server, b: Server) => a.value === b.value

describe("configuration revision bookkeeping", () => {
  it("keeps the draft's base revision when a newer server revision arrives under a dirty draft", () => {
    const first: Server = { revision: "rev-1", value: "one" }
    const second: Server = { revision: "rev-2", value: "two" }
    const draft: Server = { revision: "rev-1", value: "edited" }

    const { result, rerender } = renderHook(
      ({ server, draft }: { server: Server; draft: Server }) => useConfigRevision<Server, Server>({
        server,
        error: undefined,
        mutate,
        extract,
        equals,
        draft,
      }),
      { initialProps: { server: first, draft } },
    )

    expect(result.current.baseRevision).toBe("rev-1")
    expect(result.current.latestSnapshot?.revision).toBe("rev-1")
    expect(result.current.saveBlocked).toBe(false)

    rerender({ server: second, draft })

    expect(result.current.latestSnapshot?.revision).toBe("rev-2")
    expect(result.current.baseRevision).toBe("rev-1")
    expect(result.current.hasNewer).toBe(true)
    expect(result.current.saveBlocked).toBe(true)
  })
})
