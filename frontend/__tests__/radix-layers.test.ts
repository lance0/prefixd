import { readFileSync } from "node:fs"
import { expect, it } from "vitest"

// These packages track open layers in module state. With two copies, a dialog
// opened from a menu leaves the page unclickable and hidden after it closes.
// jsdom has no exit animations and does not show it, so check the lockfile.
// The react-dialog override in package.json keeps cmdk on the dialog version used here.
it.each(["dismissable-layer", "focus-guards", "focus-scope"])("resolves one version of Radix %s", (name) => {
  const lock = readFileSync("bun.lock", "utf8")
  const versions = new Set(Array.from(lock.matchAll(new RegExp(`\\["@radix-ui/react-${name}@([^"]+)"`, "g")), (match) => match[1]))

  expect([...versions]).toHaveLength(1)
})
