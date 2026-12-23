import { afterEach, describe, expect, it } from "vitest"
import { cleanup, render } from "@testing-library/react"
import { OriginTag } from "@/components/dashboard/status-pill"

afterEach(cleanup)

describe("origin mode tag", () => {
  it.each<[string | null | undefined, boolean, string]>([
    ["dry-run", false, "Simulation"],
    ["dry-run", true, "Simulation"],
    ["enforced", false, ""],
    ["enforced", true, ""],
    [null, false, ""],
    [undefined, false, ""],
    [null, true, "Origin unknown"],
    [undefined, true, "Origin unknown"],
    // An unrecognised mode is unknown, never treated as enforced.
    ["something-new", true, "Origin unknown"],
  ])("renders %s (showUnknown=%s) as %j", (origin, showUnknown, label) => {
    const { container } = render(<OriginTag origin={origin} showUnknown={showUnknown} />)

    expect(container.textContent).toBe(label)
    // Neutral metadata only: never a status pill or status colour.
    expect(container.querySelector("[data-tone]")).toBeNull()
    expect(container.innerHTML).not.toMatch(/success|warning|destructive|info/)
  })
})
