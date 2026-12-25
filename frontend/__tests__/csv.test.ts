import { afterEach, describe, expect, it, vi } from "vitest"

const originalCreateObjectURL = globalThis.URL.createObjectURL
const originalRevokeObjectURL = globalThis.URL.revokeObjectURL

/** Captures the Blob handed to the download link and returns a reader for its text. */
function mockCsvEnvironment() {
  let captured = new Blob()

  globalThis.URL.createObjectURL = vi.fn((blob: Blob) => {
    captured = blob

    return "blob:mock"
  })
  globalThis.URL.revokeObjectURL = vi.fn()

  return () => captured.text()
}

afterEach(() => {
  globalThis.URL.createObjectURL = originalCreateObjectURL
  globalThis.URL.revokeObjectURL = originalRevokeObjectURL
})

describe("CSV export", () => {
  it("generates correct CSV with headers and rows", async () => {
    const getContent = mockCsvEnvironment()
    const { downloadCsv } = await import("@/lib/csv")

    downloadCsv("test.csv", ["id", "name", "value"], [
      ["1", "Alice", "100"],
      ["2", "Bob", "200"],
    ])

    expect(await getContent()).toBe('"id","name","value"\n"1","Alice","100"\n"2","Bob","200"')
  })

  it("escapes fields with commas", async () => {
    const getContent = mockCsvEnvironment()
    const { downloadCsv } = await import("@/lib/csv")

    downloadCsv("test.csv", ["name"], [["hello, world"]])

    expect(await getContent()).toBe('"name"\n"hello, world"')
  })

  it("escapes fields with quotes", async () => {
    const getContent = mockCsvEnvironment()
    const { downloadCsv } = await import("@/lib/csv")

    downloadCsv("test.csv", ["name"], [['say "hi"']])

    expect(await getContent()).toBe('"name"\n"say ""hi"""')
  })

  it.each(["\r", "\r\n", "\n"])("quotes record separators %j within one field", async (separator) => {
    const getContent = mockCsvEnvironment()
    const { downloadCsv } = await import("@/lib/csv")

    downloadCsv("test.csv", ["source"], [[`normal${separator}=1+1`]])

    expect(await getContent()).toBe(`"source"\n"normal${separator}'=1+1"`)
  })

  it("sanitizes formula injection characters", async () => {
    const getContent = mockCsvEnvironment()
    const { downloadCsv } = await import("@/lib/csv")

    downloadCsv("test.csv", ["data"], [
      ['=CMD("calc")'],
      ["+1234"],
      ["-5678"],
      ["@SUM(A1)"],
      [" \t=SUM(A1)"],
      ["normal"],
    ])

    const lines = (await getContent()).split("\n")
    expect(lines[0]).toBe('"data"')
    expect(lines[1]).toBe("\"'=CMD(\"\"calc\"\")\"")
    expect(lines[2]).toBe("\"'+1234\"")
    expect(lines[3]).toBe("\"'-5678\"")
    expect(lines[4]).toBe("\"'@SUM(A1)\"")
    expect(lines[5]).toBe("\"' \t=SUM(A1)\"")
    expect(lines[6]).toBe("\"normal\"")
  })

  /** As a spreadsheet does: quotes count only at the start of a cell. */
  function cells(text: string, separator: string): string[] {
    const found: string[] = []
    let rest = text

    while (rest !== "") {
      const [whole, quoted, plain] = new RegExp(String.raw`^(?:"((?:[^"]|"")*)")?([^${separator}\r\n]*)(?:[${separator}\r\n]|$)`).exec(rest) ?? [rest, "", rest]
      found.push(`${(quoted ?? "").replaceAll('""', '"')}${plain}`)
      rest = rest.slice(whole.length || 1)
    }

    return found
  }

  it.each([
    "=1+1", "\t1", "\r1", "\n1", "\t=1+1", "＝1+1", "＋1", "－1", "＠SUM(A1)", " ＝1+1", ";=1+1", "a;=1+1", "a; ＝1+1", "a\n=1+1", "a\r\n=1+1", '"";=1+1',
    'a;"=1+1', 'a;"=1+1;b', 'a; " =1+1', 'a;"\t=1+1', 'a;"\t1', 'a\n"=1+1', 'a\r\n""=1+1', "a;\t1", "a;\t=1+1", "a\n\t1", "a\r\n\t=1+1", 'a;"＝1+1', "a;\n=1+1",
  ])("keeps %j text, also where a semicolon separates the cells", async (value) => {
    const getContent = mockCsvEnvironment()
    const { downloadCsv } = await import("@/lib/csv")

    downloadCsv("test.csv", ["first", "second"], [["ok", value]])
    const text = await getContent()

    for (const separator of [",", ";"]) {
      const read = cells(text, separator)
      expect(read.length).toBeGreaterThan(1)
      for (const cell of read) expect(cell).not.toMatch(/^(?:[\t\r\n]|\s*[=+\-@＝＋－＠])/)
    }
  })

  it.each(["a; b", "a;\n1", "a;\r\n1", "a;  1", 'a; "b"', "a = 1; b = 2", "2001:db8::1", "a-b;c+d"])("leaves %j as it is", async (value) => {
    const getContent = mockCsvEnvironment()
    const { downloadCsv } = await import("@/lib/csv")

    downloadCsv("test.csv", ["name"], [[value]])

    expect(await getContent()).toBe(`"name"\n"${value.replaceAll('"', '""')}"`)
  })

  it("puts the apostrophe right behind the separator", async () => {
    const getContent = mockCsvEnvironment()
    const { downloadCsv } = await import("@/lib/csv")

    downloadCsv("test.csv", ["name"], [['a;"=1+1'], ["a;\t=1+1"]])

    expect(await getContent()).toBe('"name"\n"a;\'""=1+1"\n"a;\'\t=1+1"')
  })

  // A pattern that goes back over the run for each of its characters needs minutes for this.
  it.each([" ", "\n", ";", '"', "\t", "; "])("reads a long run of %j once", async (one) => {
    mockCsvEnvironment()
    const { downloadCsv } = await import("@/lib/csv")

    downloadCsv("test.csv", ["name"], [[`a;${one.repeat(300_000)}b`]])
    expect(URL.createObjectURL).toHaveBeenCalledOnce()
  })

  it("handles null/undefined fields gracefully", async () => {
    const getContent = mockCsvEnvironment()
    const { downloadCsv } = await import("@/lib/csv")

    downloadCsv("test.csv", ["a", "b"], [
      [undefined, null],
      ["", "ok"],
    ])

    expect(await getContent()).toBe('"a","b"\n"",""\n"","ok"')
  })
})
