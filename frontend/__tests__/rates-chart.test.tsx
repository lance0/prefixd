import { fireEvent, render, screen } from "@testing-library/react"
import { beforeEach, expect, it, vi } from "vitest"
import RatesChart, { AttackChart } from "@/components/dashboard/rates-chart"
import { Spark } from "@/components/dashboard/rule-parts"
import type { Event } from "@/lib/api"
import { attackRates, MINUTE } from "@/lib/attack-rates"

const end = Date.parse("2026-12-22T12:00:00Z")

function report(victim_ip: string, ago: number, bps: number | null): Event {
  const at = new Date(end - ago * MINUTE).toISOString()

  return {
    event_id: `${victim_ip}-${ago}`, external_event_id: null, pop: "iad1", source: "edge-sflow", event_timestamp: at, ingested_at: at, victim_ip, vector: "udp_flood",
    action: "ban", protocol: 17, bps, pps: null, top_dst_ports_json: "[]", confidence: 0.8, outcome: "extended",
  }
}

const rates = attackRates({ events: [report("203.0.113.1", 0.5, 3e9), report("203.0.113.2", 0.5, 1e9), report("203.0.113.1", 30, 6e9)], has_more: false }, end, 60 * MINUTE, [])

beforeEach(() => vi.stubGlobal("matchMedia", (media: string) => ({ media, matches: false, addEventListener() {}, removeEventListener() {} })))

const chart = () => screen.getByRole("slider", { name: "Time on the chart" })

it("reads the last rate, and the others with the arrow keys", () => {
  const { container } = render(<RatesChart rates={rates} slotOf={({ key }) => (key.startsWith("203.0.113.1") ? 0 : 1)} />)
  expect(chart()).toHaveAttribute("aria-valuetext", expect.stringMatching(/^12:00:00.*, 4\sGbps$/))

  fireEvent.keyDown(chart(), { key: "End" })
  expect(container).toHaveTextContent(/4\sGbps.*203\.0\.113\.1.*3\sGbps.*203\.0\.113\.2.*1\sGbps/)

  // Nothing was reported in the minutes before, which is not a rate of zero.
  for (let step = 0; step < 5; step++) fireEvent.keyDown(chart(), { key: "ArrowLeft" })
  expect(chart()).toHaveAttribute("aria-valuetext", expect.stringMatching(/No reports$/))
  expect(container).toHaveTextContent("No reports")

  fireEvent.blur(chart())
  expect(container).not.toHaveTextContent("No reports")
})

it("reads the time under the pointer", () => {
  render(<AttackChart attack={rates.attacks.find(({ address }) => address === "203.0.113.1")!} color="red" />)
  chart().getBoundingClientRect = () => new DOMRect(100, 0, 600, 100)
  // Half of the hour, where the attack was reported with 6 Gbps.
  fireEvent.pointerMove(chart(), { clientX: 400 })
  expect(screen.getByText("6 Gbps", { selector: ".font-medium" })).toBeInTheDocument()
  fireEvent.pointerLeave(chart())
  expect(screen.queryByText("6 Gbps", { selector: ".font-medium" })).not.toBeInTheDocument()
})

it("reads a reported rate of 0 as a rate, also beside a report without one", () => {
  const { attacks, ...rest } = attackRates({ events: [report("203.0.113.1", 0.5, 0), { ...report("203.0.113.1", 0.6, null), event_id: "unrated" }], has_more: false }, end, 60 * MINUTE, [])
  const { unmount } = render(<RatesChart rates={{ attacks, ...rest }} slotOf={() => 0} />)
  expect(chart()).toHaveAttribute("aria-valuetext", expect.stringMatching(/, 0\sbps$/))
  unmount()
  const { container } = render(<AttackChart attack={attacks[0]} color="red" />)
  expect(chart()).toHaveAttribute("aria-valuetext", expect.stringMatching(/, 0\sbps$/))
  // One line without a gap.
  expect([...container.querySelectorAll("svg path")].map((path) => path.getAttribute("d")?.match(/M/g)?.length)).toEqual([1, 1])
})

it("draws a gap, and not a rate of zero, where an attack was reported without a rate", () => {
  const { attacks: [attack] } = attackRates({ events: [report("203.0.113.1", 0.5, 1e9), report("203.0.113.1", 10, null), report("203.0.113.1", 20, 1e9)], has_more: false }, end, 60 * MINUTE, [])
  const chartOf = render(<AttackChart attack={attack} color="red" />).container
  const sparkOf = render(<Spark attack={attack} color="red" />).container

  for (const container of [chartOf, sparkOf]) {
    const paths = [...container.querySelectorAll('[data-slot="chart"] > div > svg path, :scope > svg path')]
    expect(paths.map((path) => path.getAttribute("d")?.match(/M/g)?.length)).toEqual([2, 2])
  }
})

it("leaves out words of the time scale on a narrow chart, but never the first one", () => {
  const ticks = (container: HTMLElement) => [...container.querySelectorAll<HTMLElement>(".top-full")].map(({ textContent, className }) => [textContent?.slice(0, 5), /@max-\[(\d+)em\]:hidden/.exec(className)?.[1]])
  const { container: own } = render(<AttackChart attack={rates.attacks[0]} color="red" />)
  expect(ticks(own)).toEqual([["11:20", undefined], ["11:40", "16"]])
  const { container: all } = render(<RatesChart rates={rates} slotOf={() => 0} />)
  expect(ticks(all)).toEqual([["11:10", undefined], ["11:20", "26"], ["11:30", "16"], ["11:40", "26"], ["11:50", undefined]])
})

it("draws no broken path when there is one point in time or no traffic", () => {
  const { container } = render(<AttackChart attack={{ ...rates.attacks[0], times: [end], bps: [0] }} color="red" />)
  expect(container.innerHTML).not.toMatch(/NaN|Infinity/)
})
