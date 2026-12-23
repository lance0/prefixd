import { readFileSync } from "node:fs"
import { render } from "@testing-library/react"
import { expect, it } from "vitest"
import { Bat } from "@/components/bat"

const paths = (root: ParentNode) => [...root.querySelectorAll("path")].map((path) => path.getAttribute("d"))

it("the bat in the page is the one in the browser icon", () => {
  const { container } = render(<Bat />)
  const icon = new DOMParser().parseFromString(readFileSync("public/icon.svg", "utf8"), "image/svg+xml")
  expect(paths(container)).toHaveLength(4)
  expect(paths(container)).toEqual(paths(icon))
})
