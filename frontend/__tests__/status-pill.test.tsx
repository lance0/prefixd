import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import { StatusPill } from "@/components/dashboard/status-pill"

describe("StatusPill", () => {
  it("pairs the hue with a visible text label and a decorative dot", () => {
    const { container } = render(<StatusPill tone="danger">escalated</StatusPill>)
    const pill = screen.getByText("escalated")
    expect(pill).toHaveAttribute("data-tone", "danger")
    expect(pill.className).toContain("text-destructive")
    expect(container.querySelector('[aria-hidden="true"]')).not.toBeNull()
  })
})
