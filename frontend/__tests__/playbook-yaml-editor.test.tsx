import { afterEach, describe, expect, it, vi } from "vitest"
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { MODE_SENTENCES } from "@/components/dashboard/playbook-editor"
import { PlaybookYamlEditor } from "@/components/dashboard/playbook-yaml-editor"
import type { ConfigPlaybook } from "@/lib/api"

const playbooks: ConfigPlaybook[] = [{
  name: "udp-policy",
  mode: "enforce",
  match: { vector: "udp_flood", require_top_ports: true },
  steps: [
    { action: "police", rate_bps: 8000000, ttl_seconds: 120 },
    { action: "discard", ttl_seconds: 180, require_confidence_at_least: 0, require_persistence_seconds: 60 },
  ],
}]

afterEach(cleanup)

/** The YAML editor's textarea, checked rather than asserted. */
function yamlText(): string {
  const textbox = screen.getByRole("textbox")

  if (!(textbox instanceof HTMLTextAreaElement)) throw new Error("expected the YAML textarea")

  return textbox.value
}

function edit(text: string) {
  fireEvent.change(screen.getByRole("textbox"), { target: { value: text } })
}

describe("playbook YAML editing", () => {
  it("round-trips generated YAML and preserves zero confidence when applying an edit", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    render(<PlaybookYamlEditor playbooks={playbooks} onSave={onSave} saving={false} />)
    const initial = yamlText()
    expect(initial).toContain("require_confidence_at_least: 0")
    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled()

    edit(initial.replace("ttl_seconds: 120", "ttl_seconds: 121"))
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))

    await waitFor(() => expect(onSave).toHaveBeenCalledWith([{
      ...playbooks[0],
      steps: [{ ...playbooks[0].steps[0], ttl_seconds: 121 }, playbooks[0].steps[1]],
    }]))
  })

  it.each([
    { label: "ASCII maximum", name: "a".repeat(128), valid: true },
    { label: "ASCII over maximum", name: "a".repeat(129), valid: false },
    { label: "two-byte maximum", name: "é".repeat(64), valid: true },
    { label: "two-byte over maximum", name: `${"é".repeat(64)}a`, valid: false },
    { label: "four-byte maximum", name: "\u{10400}".repeat(32), valid: true },
    { label: "four-byte over maximum", name: `${"\u{10400}".repeat(32)}a`, valid: false },
  ])("counts UTF-8 name bytes: $label", async ({ name, valid }) => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    render(<PlaybookYamlEditor playbooks={playbooks} onSave={onSave} saving={false} />)
    const initial = yamlText()
    edit(initial.replace("udp-policy", name))
    const apply = screen.getByRole("button", { name: "Apply" })

    if (valid) {
      expect(apply).toBeEnabled()
      fireEvent.click(apply)
      await waitFor(() => expect(onSave).toHaveBeenCalledWith([{ ...playbooks[0], name }]))
    } else {
      expect(apply).toBeDisabled()
      expect(screen.getByText(/name exceeds 128 bytes/)).toBeVisible()
      fireEvent.click(apply)
      expect(onSave).not.toHaveBeenCalled()
    }
  })

  it("preserves merged action values before validation and submission", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    render(<PlaybookYamlEditor playbooks={playbooks} onSave={onSave} saving={false} />)
    edit(`playbooks:
  - name: merged-policy
    mode: enforce
    match:
      vector: udp_flood
    steps:
      - &defaults
        action: discard
        ttl_seconds: 60
      - <<: *defaults
        ttl_seconds: 75
        rate_bps: 8000000
`)
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))

    await waitFor(() => expect(onSave).toHaveBeenCalledWith([{
      name: "merged-policy",
      mode: "enforce",
      match: { vector: "udp_flood" },
      steps: [
        { action: "discard", ttl_seconds: 60 },
        { action: "discard", ttl_seconds: 75, rate_bps: 8000000 },
      ],
    }]))
  })

  it("names an unknown top-level key instead of dropping it", () => {
    const onSave = vi.fn()
    render(<PlaybookYamlEditor playbooks={playbooks} onSave={onSave} saving={false} />)
    edit(`${yamlText()}default_playbook:
  steps: []
`)

    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled()
    expect(screen.getByText("unknown top-level key `default_playbook`; only 'playbooks' is allowed")).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))
    expect(onSave).not.toHaveBeenCalled()
  })

  it.each([
    "",
    "playbooks: [",
    "playbooks: not-an-array",
    'playbooks: !!js/function "function () { return 1 }"',
  ])("blocks applying an empty, malformed or unsafe YAML draft: %j", (draft) => {
    const onSave = vi.fn()
    render(<PlaybookYamlEditor playbooks={playbooks} onSave={onSave} saving={false} />)
    edit(draft)

    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled()
    expect(screen.getByText(/YAML parse error:|top-level 'playbooks' array/)).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))
    expect(onSave).not.toHaveBeenCalled()
  })

  it("writes mode for loaded data even when the API omitted it", () => {
    const { mode: _mode, ...legacy } = playbooks[0]

    render(<PlaybookYamlEditor playbooks={[legacy]} onSave={vi.fn()} saving={false} />)
    expect(yamlText()).toContain("mode: enforce")
  })

  it("requires a stated mode in edited YAML before Apply or a form transfer", () => {
    const onSave = vi.fn()
    const onDraft = vi.fn()
    const observing = { ...playbooks[0], mode: "observe" as const }

    render(<PlaybookYamlEditor playbooks={[observing]} onSave={onSave} onDraft={onDraft} saving={false} />)
    expect(yamlText()).toContain("mode: observe")
    edit(yamlText().replace(/^\s*mode: observe\n/m, ""))

    expect(screen.getByText("Playbook #1: Say mode: enforce or mode: observe.")).toBeVisible()
    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled()
    expect(onDraft.mock.lastCall?.[0]).toMatchObject({ save: null, transfer: null })
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))
    expect(onSave).not.toHaveBeenCalled()
  })

  it("shows the enforce notice when YAML promotes an observer or adds an enforced playbook", () => {
    const observing = { ...playbooks[0], mode: "observe" as const }

    render(<PlaybookYamlEditor playbooks={[observing]} onSave={vi.fn()} saving={false} />)
    expect(screen.queryByText(MODE_SENTENCES.enforce)).toBeNull()
    edit(yamlText().replace("mode: observe", "mode: enforce"))
    expect(screen.getByText(MODE_SENTENCES.enforce)).toBeVisible()
    edit(`playbooks:
  - name: new-enforced
    mode: enforce
    match:
      vector: udp_flood
    steps:
      - action: discard
        ttl_seconds: 60
`)
    expect(screen.getByText(MODE_SENTENCES.enforce)).toBeVisible()
    edit(`playbooks:
  - name: new-observer
    mode: observe
    match:
      vector: udp_flood
    steps:
      - action: discard
        ttl_seconds: 60
`)
    expect(screen.queryByText(MODE_SENTENCES.enforce)).toBeNull()
  })

  it("names an unknown step action instead of submitting it", () => {
    const onSave = vi.fn()
    render(<PlaybookYamlEditor playbooks={playbooks} onSave={onSave} saving={false} />)
    edit(yamlText().replace("action: discard", "action: drop"))

    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled()
    expect(screen.getByText('Playbook "udp-policy" step 2: action must be one of police, discard, blackhole')).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))
    expect(onSave).not.toHaveBeenCalled()
  })
})
