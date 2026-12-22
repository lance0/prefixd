import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import { PlaybookEditor } from "@/components/dashboard/playbook-editor"
import { PlaybookYamlEditor } from "@/components/dashboard/playbook-yaml-editor"
import { failure, json, renderApp, useFakeController } from "./support/fake-controller"
import {
  amplificationTools, ampStep, createdAt, installAmplificationEnvironment, loaded, savePlaybooks, yamlText,
} from "./support/amplification-surfaces"

const controller = useFakeController()

installAmplificationEnvironment(controller)

const { sentPlaybooks } = amplificationTools(controller)

describe("playbook editors with rules and blackhole steps", () => {
  beforeEach(() => {
    controller.route("PUT", "/v1/config/playbooks", (request) => json({ ...JSON.parse(request.body ?? ""), total_playbooks: 2, loaded_at: createdAt, revision: "amp-revision-2" }))
  })

  it("form: loads, edits the step TTL, and sends every rule field and unknown key", async () => {
    renderApp(<PlaybookEditor playbooks={loaded} onSave={savePlaybooks} saving={false} />, { withoutAuth: true })
    expect(screen.getByText("UDP src from event → discard")).toBeInTheDocument()
    expect(screen.getByText("UDP non-first fragments → police 20 Mbps")).toBeInTheDocument()
    expect(screen.getByText("UDP src 11211 length 1000–65535 B → discard")).toBeInTheDocument()
    expect(screen.getByText("blackhole")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Save all/ })).toBeDisabled()

    fireEvent.click(screen.getByRole("button", { name: "Edit playbook amp_reflection" }))
    expect(screen.getByText("Edit rules in the YAML view. This form keeps them unchanged.")).toBeInTheDocument()
    expect(screen.queryByRole("combobox", { name: "Step 1 action" })).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText("Step 1 TTL (seconds)"), { target: { value: "240" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))

    await waitFor(() => expect(controller.calls("PUT", "/v1/config/playbooks")).toHaveLength(1))
    expect(sentPlaybooks()).toEqual([
      { ...loaded[0], steps: [{ ...ampStep, ttl_seconds: 240 }] },
      loaded[1],
    ])
  })

  it("YAML: loads, edits, and sends every rule field and unknown key", async () => {
    renderApp(<PlaybookYamlEditor playbooks={loaded} onSave={savePlaybooks} saving={false} />, { withoutAuth: true })
    const text = yamlText()
    expect(text).toContain("src_ports: from_event")
    expect(text).toContain("action: blackhole")
    expect(text).toContain("future_key:")

    fireEvent.change(screen.getByRole("textbox", { name: "Playbooks YAML" }), { target: { value: text.replace("ttl_seconds: 300", "ttl_seconds: 240") } })
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))

    await waitFor(() => expect(controller.calls("PUT", "/v1/config/playbooks")).toHaveLength(1))
    const withoutNulls = JSON.parse(JSON.stringify(loaded, (_key, value) => value ?? undefined))
    withoutNulls[0].steps[0].ttl_seconds = 240
    expect(sentPlaybooks()).toEqual(withoutNulls)
  })

  it.each(["form", "YAML"])("%s: shows the controller's validation errors verbatim", async (view) => {
    const refusal = "playbook[0] (\"amp_reflection\") step[0]: rule[1]: fragment matching not allowed (guardrails.allow_fragment_match=false)"
    controller.route("PUT", "/v1/config/playbooks", () => json({ code: "validation_failed", error: "invalid playbook config", details: { errors: [refusal] } }, 400))

    if (view === "form") {
      renderApp(<PlaybookEditor playbooks={loaded} onSave={savePlaybooks} saving={false} />, { withoutAuth: true })
      fireEvent.click(screen.getByRole("button", { name: "Remove playbook volumetric_blackhole" }))
      fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    } else {
      renderApp(<PlaybookYamlEditor playbooks={loaded} onSave={savePlaybooks} saving={false} />, { withoutAuth: true })
      fireEvent.change(screen.getByRole("textbox", { name: "Playbooks YAML" }), { target: { value: `${yamlText()}\n` } })
      fireEvent.click(screen.getByRole("button", { name: "Apply" }))
    }

    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("The controller refused the save:")
    expect(within(alert).getByText(refusal)).toBeInTheDocument()
  })

  it("flags a blackhole step in an amplification playbook before saving", () => {
    renderApp(<PlaybookYamlEditor playbooks={loaded} onSave={savePlaybooks} saving={false} />, { withoutAuth: true })
    const draft = "playbooks:\n  - name: amp\n    mode: enforce\n    match:\n      vector: udp_amplification\n    steps:\n      - action: blackhole\n        ttl_seconds: 600\n"
    fireEvent.change(screen.getByRole("textbox", { name: "Playbooks YAML" }), { target: { value: draft } })
    expect(screen.getByText(/a blackhole step is not valid in udp_amplification playbooks/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled()
  })
})

describe("controller failure text", () => {
  it("shows only the status when a non-JSON failure body could carry arbitrary text", async () => {
    controller.route("PUT", "/v1/config/playbooks", () => failure(502, "submitted value 203.0.113.10"))
    renderApp(<PlaybookEditor playbooks={loaded} onSave={savePlaybooks} saving={false} />, { withoutAuth: true })
    fireEvent.click(screen.getByRole("button", { name: "Remove playbook volumetric_blackhole" }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("API error 502")
    expect(alert).not.toHaveTextContent("submitted value")
  })
})
