const FORMULA = String.raw`[=+\-@＝＋－＠]`
/** What a spreadsheet can take for a formula, and white space that hides one. */
const UNSAFE_START = new RegExp(String.raw`^(?:[\t\r\n]|\s*${FORMULA})`)
/**
 * Where the list separator is a semicolon, one inside a cell begins a new cell in spite of the quotes, and so does a line
 * break. Quotes and white space hide a formula there too. No line break in that run: each one is a start of its own.
 */
const UNSAFE_WITHIN = new RegExp(String.raw`[;\r\n](?=(?:"|[^\S\r\n])*${FORMULA}|"*\t)`, "g")

/** An apostrophe makes a cell text. Without the quotes, some characters would end it. */
function csvCell(field: string | null | undefined): string {
  const text = field ?? ""
  const safe = `${UNSAFE_START.test(text) ? "'" : ""}${text.replaceAll(UNSAFE_WITHIN, "$&'")}`

  return `"${safe.replaceAll('"', '""')}"`
}

export function downloadCsv(filename: string, headers: string[], rows: (string | null | undefined)[][]) {
  const csv = [headers, ...rows].map((row) => row.map(csvCell).join(",")).join("\n")

  const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" })
  const url = URL.createObjectURL(blob)
  const a = document.createElement("a")
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}
