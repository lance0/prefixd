import { describe, expect, it } from "vitest"
import { axisLabels, chooseScale, lineWidth, orderByEnd, SCALES } from "@/lib/rule-scale"

const MINUTE = 60_000
const now = Date.parse("2026-12-01T12:00:00Z")
const ends = (...minutes: number[]) => minutes.map((value) => now + value * MINUTE)

describe("the shared scale", () => {
  it.each([
    ["every rule fits", ends(1, 10, 30), SCALES[0]],
    ["exactly three quarters fit", ends(5, 10, 15, 1000), SCALES[0]],
    ["fewer than three quarters fit", ends(5, 10, 100, 1000), SCALES[1]],
    ["most rules last a day", ends(10, 1000, 1000, 1000), SCALES[2]],
    ["nothing fits any scale", ends(9000, 9000), SCALES[2]],
    ["there are no rules", [], SCALES[0]],
    ["ended and unreadable rules, which have no line, are the majority", [...ends(-5, -5, 1000), NaN], SCALES[2]],
  ])("when %s", (_name, list, scale) => {
    expect(chooseScale(list, now)).toBe(scale)
  })

  it("holds still while the pointer or focus is in the list", () => {
    expect(chooseScale(ends(1000), now, SCALES[0])).toBe(SCALES[0])
  })

  it("labels now, the thirds and the end", () => {
    expect(SCALES.map((scale) => axisLabels(scale).map((label) => label.replace("\u00a0", " ")))).toEqual([
      ["now", "10 min", "20 min", "30 min"],
      ["now", "60 min", "2 h", "3 h"],
      ["now", "8 h", "16 h", "24 h"],
    ])
  })
})

describe("the width of a line", () => {
  it.each([[15, { percent: 50, over: false }], [30, { percent: 100, over: false }], [31, { percent: 100, over: true }], [0, null], [-1, null]])("%i minutes on the 30 minute scale", (minutes, width) => {
    expect(lineWidth(now + minutes * MINUTE, now, SCALES[0])).toEqual(width)
  })

  it("is nothing for an unreadable end", () => {
    expect(lineWidth(NaN, now, SCALES[0])).toBeNull()
  })
})

describe("the order of the rows", () => {
  const row = (id: string, minutes: number) => ({ id, end: now + minutes * MINUTE })
  const ids = (rows: { id: string }[]) => rows.map(({ id }) => id).join("")

  it("puts the soonest end first, equal ends by id, and an unreadable end last", () => {
    const rows = [row("d", 9), { id: "x", end: NaN }, row("b", 5), row("a", 5), row("c", -1)]
    expect(ids(orderByEnd(rows))).toBe("cabdx")
    expect(ids(rows)).toBe("dxbac")
  })

  it("keeps the rows in place while held, although their ends changed", () => {
    expect(ids(orderByEnd([row("a", 50), row("b", 5), row("c", 9)], ["a", "b", "c"]))).toBe("abc")
  })

  it("puts new rows in their place while held and drops the gone ones", () => {
    expect(ids(orderByEnd([row("a", 2), row("c", 9), row("n", 5), row("z", 99)], ["a", "b", "c"]))).toBe("ancz")
  })
})
