import * as yaml from "js-yaml"
import { ApiError, type JsonValue } from "@/lib/api"

export type ConflictReason = "version_changed" | "file_changed" | "restart_required"

export const REVIEW_REVISION_CHANGED_MESSAGE = "The configuration changed while you were confirming. Review the newer version before saving again."

/** The controller's conflict reason; unknown or missing reasons mean a newer version. */
export function conflictReasonOf(error: Error): ConflictReason | null {
  if (!(error instanceof ApiError) || error.code !== "conflict_config_revision") return null

  if (error.conflictReason === "file_changed" || error.conflictReason === "restart_required") {
    return error.conflictReason
  }

  return "version_changed"
}

/** YAML with every field the API sent; null fields, which it sends for unset options, are left out unless preserved. */
export function toYaml<T>(value: T, { preserveNulls = false }: { preserveNulls?: boolean } = {}): string {
  return yaml.dump(JSON.parse(JSON.stringify(value, (_key, entry: JsonValue | undefined) => preserveNulls ? entry : entry ?? undefined)), { lineWidth: 120, noRefs: true })
}

export interface DiffLine {
  text: string
  change: "added" | "removed" | null
}

/** 4 MB for each comparison, enough for a changed region of 1,000 lines. */
const MAX_DIFF_CELLS = 1_000_000

/** Lines of `after`, with the lines `before` had in their place marked removed. */
export function diffLines(before: string, after: string): DiffLine[] {
  const a = before.trimEnd().split("\n")
  const b = after.trimEnd().split("\n")
  let start = 0
  let end = 0

  while (start < a.length && start < b.length && a[start] === b[start]) start++

  while (end < a.length - start && end < b.length - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end++

  const same = (text: string): DiffLine => ({ text, change: null })
  const oldLines = a.slice(start, a.length - end)
  const newLines = b.slice(start, b.length - end)

  const head = b.slice(0, start).map(same)
  const tail = b.slice(b.length - end).map(same)

  const width = newLines.length + 1
  const cells = (oldLines.length + 1) * width

  // The matrix below grows with the square of the changed region; past the cap, show it as replaced.
  if (oldLines.length === 0 || newLines.length === 0 || cells > MAX_DIFF_CELLS) {
    const marked = (lines: string[], change: DiffLine["change"]) => lines.map((text) => ({ text, change }))

    return [...head, ...marked(oldLines, "removed"), ...marked(newLines, "added"), ...tail]
  }

  // common[i * width + j] is the longest common run of lines from oldLines[i] and newLines[j] onward.
  const common = new Uint32Array(cells)

  for (let i = oldLines.length - 1; i >= 0; i--) {
    for (let j = newLines.length - 1; j >= 0; j--) {
      const at = i * width + j
      common[at] = oldLines[i] === newLines[j] ? common[at + width + 1] + 1 : Math.max(common[at + width], common[at + 1])
    }
  }

  const middle: DiffLine[] = []
  let i = 0
  let j = 0

  while (i < oldLines.length || j < newLines.length) {
    if (i < oldLines.length && j < newLines.length && oldLines[i] === newLines[j]) {
      middle.push(same(newLines[j++]))
      i++
    } else if (i < oldLines.length && (j === newLines.length || common[(i + 1) * width + j] >= common[i * width + j + 1])) {
      middle.push({ text: oldLines[i++], change: "removed" })
    } else {
      middle.push({ text: newLines[j++], change: "added" })
    }
  }

  return [...head, ...middle, ...tail]
}
