import { describe, it, expect, beforeEach } from "vitest"
import { screen, act, within, waitFor, fireEvent } from "@testing-library/react"
import { Suspense } from "react"
import SignalGroupDetailPage from "@/app/(dashboard)/correlation/groups/[id]/page"
import type { ConfigPlaybook, CorrelationConfig, SignalGroupDetailResponse, SignalGroupEvent } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

// ─── Sample Data ────────────────────────────────────────

const sampleEvents: SignalGroupEvent[] = [
  {
    group_id: "grp-1",
    event_id: "evt-001-aaaa-bbbb-cccc",
    source: "fastnetmon",
    confidence: 0.95,
    source_weight: 1.0,
    ingested_at: new Date(Date.now() - 300000).toISOString(),
  },
  {
    group_id: "grp-1",
    event_id: "evt-002-aaaa-bbbb-cccc",
    source: "alertmanager",
    confidence: 0.8,
    source_weight: 0.8,
    ingested_at: new Date(Date.now() - 240000).toISOString(),
  },
]

const resolvedGroup: SignalGroupDetailResponse = {
  group_id: "grp-1",
  victim_ip: "203.0.113.10",
  vector: "udp_flood",
  created_at: new Date(Date.now() - 300000).toISOString(),
  window_expires_at: new Date(Date.now() + 300000).toISOString(),
  derived_confidence: 0.88,
  source_count: 2,
  status: "resolved",
  corroboration_met: true,
  events: sampleEvents,
  mitigation_id: "mit-001-aaaa-bbbb-cccc",
}

const openGroup: SignalGroupDetailResponse = {
  group_id: "grp-2",
  victim_ip: "198.51.100.25",
  vector: "syn_flood",
  created_at: new Date(Date.now() - 120000).toISOString(),
  window_expires_at: new Date(Date.now() + 180000).toISOString(),
  derived_confidence: 0.45,
  source_count: 1,
  status: "open",
  corroboration_met: false,
  events: [sampleEvents[0]],
  mitigation_id: null,
}

const expiredGroup: SignalGroupDetailResponse = {
  group_id: "grp-3",
  victim_ip: "192.0.2.100",
  vector: "ntp_amplification",
  created_at: new Date(Date.now() - 600000).toISOString(),
  window_expires_at: new Date(Date.now() - 300000).toISOString(),
  derived_confidence: 0.65,
  source_count: 1,
  status: "expired",
  corroboration_met: false,
  events: [sampleEvents[0]],
  mitigation_id: null,
}

const sampleConfig: CorrelationConfig = {
  enabled: true,
  window_seconds: 300,
  min_sources: 2,
  confidence_threshold: 0.5,
  default_weight: 1.0,
  sources: {
    fastnetmon: { weight: 1.0, type: "detector", confidence_mapping: {} },
    alertmanager: { weight: 0.8, type: "telemetry", confidence_mapping: {} },
  },
}

const guardPlaybook: ConfigPlaybook = {
  name: "udp_guard",
  mode: "enforce",
  match: { vector: "udp_flood" },
  correlation: { min_sources: 2, confidence_threshold: 0.6 },
  steps: [],
}

// ─── Setup ──────────────────────────────────────────────

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("viewer"))
  serveConfig(sampleConfig)
  servePlaybooks([])
})

function serveConfig(config: CorrelationConfig) {
  controller.route("GET", "/v1/config/correlation", () => json({ config, loaded_at: new Date().toISOString() }))
}

function servePlaybooks(playbooks: ConfigPlaybook[]) {
  controller.route("GET", "/v1/config/playbooks", () =>
    json({ playbooks, total_playbooks: playbooks.length, loaded_at: new Date().toISOString(), revision: "rev-1" }))
}

/** What stands beside a label in the facts. */
const fact = (label: string) => screen.getByText(label, { selector: "dt" }).nextElementSibling!

function expectUnknownRequirement() {
  expect(screen.getByText("What it needs is not known.")).toBeInTheDocument()
  expect(fact("Confidence")).toHaveTextContent("Needed: Unknown")
  expect(fact("Detectors")).toHaveTextContent("Needed: Unknown")
}

/** Serves one signal group: its detail, a pending request, or a failure. */
function serveGroup(id: string, answer: SignalGroupDetailResponse | Response | "pending") {
  controller.route("GET", `/v1/signal-groups/${id}`, () =>
    answer === "pending" ? deferred<Response>().promise : answer instanceof Response ? answer : json(answer))
}

// ─── Tests ──────────────────────────────────────────────

// Helper: render page and wait for the async params promise to resolve
async function renderPage(id: string) {
  let result!: ReturnType<typeof renderApp>
  await act(async () => {
    result = renderApp(
      <Suspense fallback={<div>Loading suspense...</div>}>
        <SignalGroupDetailPage params={Promise.resolve({ id })} />
      </Suspense>,
      { url: `/correlation/groups/${id}` },
    )
  })
  await waitFor(() => expect(controller.calls("GET", `/v1/signal-groups/${id}`)).toHaveLength(1))
  await settle()
  await settle()

  return result
}

describe("SignalGroupDetailPage", () => {
  it("renders loading state", async () => {
    serveGroup("grp-1", "pending")

    await renderPage("grp-1")

    // A structural skeleton inside the page, not a full-page spinner
    expect(screen.getByRole("status", { name: "Loading the attack" })).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1, name: "Attack" })).toBeInTheDocument()
  })

  it("renders not-found state for a coded unknown group ID", async () => {
    serveGroup("unknown-id", json({ code: "not_found", error: "signal group not found" }, 404))

    await renderPage("unknown-id")

    expect(screen.getByText("This attack is not known")).toBeInTheDocument()
    expect(
      screen.getByText("It may be older than what is kept."),
    ).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Attacks" })).toHaveAttribute("href", "/correlation/groups")
  })

  it.each([
    ["missing code", { error: "signal group not found" }],
    ["wrong code", { code: "route_not_found", error: "signal group not found" }],
  ])("renders an error, not not-found, for a 404 with %s", async (_label, body) => {
    serveGroup("unknown-id", json(body, 404))

    await renderPage("unknown-id")

    expect(screen.getByRole("alert")).toHaveTextContent("This attack could not be loaded")
    expect(screen.queryByText("This attack is not known")).not.toBeInTheDocument()
  })

  it("renders a retryable error, not not-found, when the request fails", async () => {
    serveGroup("some-id", failure(502, "bad gateway"))

    await renderPage("some-id")

    expect(screen.getByRole("alert")).toHaveTextContent("This attack could not be loaded")
    expect(screen.queryByText("This attack is not known")).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    await waitFor(() => expect(controller.calls("GET", "/v1/signal-groups/some-id")).toHaveLength(2))
  })

  it("renders resolved group with all sections", async () => {
    serveGroup("grp-1", resolvedGroup)

    await renderPage("grp-1")

    expect(screen.getByRole("heading", { level: 1, name: "203.0.113.10" })).toBeInTheDocument()
    expect(fact("Attack")).toHaveTextContent("UDP flood")
    expect(screen.getByText("Rule added")).toBeInTheDocument()
    expect(fact("Detectors")).toHaveTextContent("2")
    expect(screen.getByText("Enough detectors agree")).toBeInTheDocument()

    const reports = within(screen.getByRole("region", { name: "Reports" }))
    expect(reports.getByText("2 reports")).toBeInTheDocument()
    expect(reports.getAllByRole("columnheader").map(({ textContent }) => textContent)).toEqual(["Detector", "Reported", "Weight", "Adds"])
    expect(reports.getByRole("link", { name: "fastnetmon" })).toBeInTheDocument()
    expect(reports.getByRole("link", { name: "alertmanager" })).toBeInTheDocument()
    expect(reports.getByRole("rowheader", { name: "Confidence" })).toBeInTheDocument()

    expect(within(fact("Rule") as HTMLElement).getByRole("link")).toHaveAttribute("href", "/mitigations/mit-001-aaaa-bbbb-cccc")
  })

  it("names a missing detector and links its report", async () => {
    serveGroup("grp-missing-source", {
      ...resolvedGroup,
      group_id: "grp-missing-source",
      events: [{ ...sampleEvents[0], source: null }],
    })

    await renderPage("grp-missing-source")

    const reports = within(screen.getByRole("region", { name: "Reports" }))
    const link = reports.getByRole("link", { name: "Unknown detector" })

    expect(link).toHaveAttribute("href", "/events?id=evt-001-aaaa-bbbb-cccc")
  })

  it("renders open group with pending corroboration", async () => {
    serveGroup("grp-2", openGroup)

    await renderPage("grp-2")

    // Header
    expect(screen.getByText("198.51.100.25")).toBeInTheDocument()
    expect(fact("Attack")).toHaveTextContent("SYN flood")
    expect(screen.getByText("Waits for reports")).toBeInTheDocument()

    // A group without a recorded playbook has no known requirement
    expectUnknownRequirement()

    // No mitigation - open status explanation
    expect(fact("Rule")).toHaveTextContent("No linked ruleLimits and the rules that are there decide too, also when enough detectors agree.")
  })

  it("renders expired group with appropriate explanation", async () => {
    serveGroup("grp-3", expiredGroup)

    await renderPage("grp-3")

    // Status badge
    expect(screen.getByText("No new rule")).toBeInTheDocument()

    // A group without a recorded playbook has no known requirement
    expectUnknownRequirement()

    // No mitigation - expired explanation
    expect(fact("Rule")).toHaveTextContent("No linked ruleThe time for more reports ended before enough detectors agreed.")
  })

  it("does not say that detectors disagreed when an expired group was corroborated", async () => {
    serveGroup("grp-3", { ...expiredGroup, corroboration_met: true })
    await renderPage("grp-3")
    expect(fact("Rule")).toHaveTextContent("None is linked to this attack.")
    expect(screen.queryByText(/before enough detectors agreed/)).not.toBeInTheDocument()
  })

  it("renders confidence breakdown with correct math", async () => {
    serveGroup("grp-1", resolvedGroup)

    await renderPage("grp-1")

    // The derived confidence of 88% appears in both the confidence table and summary sidebar
    const allConfidence = screen.getAllByText("88%")
    expect(allConfidence.length).toBeGreaterThanOrEqual(2) // table footer + summary

    // Weight column should show total weight
    // fastnetmon 1.0 + alertmanager 0.8 = 1.8
    expect(screen.getByText("1.8")).toBeInTheDocument()
  })

  // JSON cannot carry NaN, so the API's invalid confidence is an out-of-range fraction.
  it.each([
    [0, "0%"], [null, "Unavailable"], [1.5, "Invalid"],
  ])("does not replace raw or weighted confidence %s with a fabricated zero", async (confidence, label) => {
    servePlaybooks([{ ...guardPlaybook, correlation: null }])
    serveGroup("grp-1", {
      ...resolvedGroup,
      playbook_name: "udp_guard",
      derived_confidence: 0,
      events: [{ ...sampleEvents[0], confidence }],
    })
    serveConfig({ ...sampleConfig, confidence_threshold: 0 })
    await renderPage("grp-1")
    const row = within(screen.getByRole("table")).getByText("fastnetmon").closest("tr")!
    const cells = within(row).getAllByRole("cell")
    expect(cells[1]).toHaveTextContent(label)
    expect(cells[3]).toHaveTextContent(label)
    expect(screen.getByRole("meter", { name: "Confidence" })).toHaveAttribute("aria-valuenow", "0")
    expect(fact("Confidence")).toHaveTextContent("Needed: 0%")
  })

  it("matches the backend's zero contribution for valid signals with zero total weight", async () => {
    serveGroup("grp-1", {
      ...resolvedGroup,
      derived_confidence: 0,
      events: sampleEvents.map(event => ({ ...event, source_weight: 0 })),
    })
    await renderPage("grp-1")
    const table = screen.getByRole("table")

    for (const [source, raw] of [["fastnetmon", "95%"], ["alertmanager", "80%"]]) {
      const cells = within(within(table).getByText(source).closest("tr")!).getAllByRole("cell")
      expect(cells[1]).toHaveTextContent(raw)
      expect(cells[2]).toHaveTextContent("0.0")
      expect(cells[3]).toHaveTextContent("0%")
    }

    expect(within(table).queryByText("Invalid")).not.toBeInTheDocument()
    expect(screen.getByRole("meter", { name: "Confidence" })).toHaveAttribute("aria-valuenow", "0")
  })

  it("shows invalid derived confidence without drawing an evidence bar", async () => {
    serveGroup("grp-1", { ...resolvedGroup, derived_confidence: 1.5 })
    await renderPage("grp-1")
    expect(screen.getAllByText("Invalid")).toHaveLength(2)
    expect(screen.queryByRole("meter")).not.toBeInTheDocument()
  })

  it("uses the group's playbook override to say what it is waiting for", async () => {
    serveConfig({ ...sampleConfig, min_sources: 1, confidence_threshold: 0.5 })
    servePlaybooks([guardPlaybook])
    serveGroup("grp-reported", {
      ...openGroup,
      group_id: "grp-reported",
      playbook_name: "udp_guard",
      source_count: 1,
      derived_confidence: 0.45,
    })

    await renderPage("grp-reported")

    expect(screen.queryByText("0 more distinct sources needed")).not.toBeInTheDocument()
    expect(screen.queryByText("Pending corroboration 1/1")).not.toBeInTheDocument()
    expect(screen.getByText(/Waiting for 1 more detector\./)).toBeInTheDocument()
    expect(
      screen.getByText(/Confidence 0\.45 is below the 0\.60 this playbook needs\.$/),
    ).toBeInTheDocument()
    expect(screen.queryByText(/0 more/)).not.toBeInTheDocument()
    expect(screen.queryByText("Pending corroboration 1/1")).not.toBeInTheDocument()
    expect(fact("Confidence")).toHaveTextContent("Needed: 60%")
    expect(fact("Detectors")).toHaveTextContent("Needed: 2")
  })

  it("falls back to the global confidence threshold when the playbook sets only sources", async () => {
    serveConfig({ ...sampleConfig, min_sources: 2, confidence_threshold: 0.7 })
    servePlaybooks([{ ...guardPlaybook, correlation: { min_sources: 3, confidence_threshold: null } }])
    serveGroup("grp-fallback-sources", {
      ...openGroup,
      group_id: "grp-fallback-sources",
      playbook_name: "udp_guard",
      source_count: 2,
      derived_confidence: 0.8,
    })

    await renderPage("grp-fallback-sources")

    expect(screen.getByText(/Waiting for 1 more detector\./)).toBeInTheDocument()
    expect(screen.queryByText(/is below/)).not.toBeInTheDocument()
    expect(fact("Confidence")).toHaveTextContent("Needed: 70%")
    expect(fact("Detectors")).toHaveTextContent("Needed: 3")
  })

  it("falls back to the global source minimum when the playbook sets only confidence", async () => {
    serveConfig({ ...sampleConfig, min_sources: 2, confidence_threshold: 0.5 })
    servePlaybooks([{ ...guardPlaybook, correlation: { min_sources: null, confidence_threshold: 0.6 } }])
    serveGroup("grp-fallback-confidence", {
      ...openGroup,
      group_id: "grp-fallback-confidence",
      playbook_name: "udp_guard",
      source_count: 2,
      derived_confidence: 0.45,
    })

    await renderPage("grp-fallback-confidence")

    expect(
      screen.getByText(/Confidence 0\.45 is below the 0\.60 this playbook needs\.$/),
    ).toBeInTheDocument()
    expect(screen.queryByText(/Waiting for/)).not.toBeInTheDocument()
    expect(fact("Confidence")).toHaveTextContent("Needed: 60%")
    expect(fact("Detectors")).toHaveTextContent("Needed: 2")
  })

  it("shows enough precision to tell a near miss from the threshold", async () => {
    servePlaybooks([{ ...guardPlaybook, correlation: { min_sources: 2, confidence_threshold: 0.6 } }])
    serveGroup("grp-near-miss", {
      ...openGroup,
      group_id: "grp-near-miss",
      playbook_name: "udp_guard",
      source_count: 2,
      derived_confidence: 0.598,
    })

    await renderPage("grp-near-miss")

    expect(screen.queryByText("Confidence 0.60 is below the 0.60 this playbook needs")).not.toBeInTheDocument()
    expect(
      screen.getByText("Confidence 0.598 is below the 0.600 this playbook needs."),
    ).toBeInTheDocument()
  })

  it("names plural missing detectors and only the unmet requirement", async () => {
    servePlaybooks([{ ...guardPlaybook, correlation: { min_sources: 3, confidence_threshold: 0.6 } }])
    serveGroup("grp-plural", {
      ...openGroup,
      group_id: "grp-plural",
      playbook_name: "udp_guard",
      source_count: 1,
      derived_confidence: 0.9,
    })

    await renderPage("grp-plural")

    expect(screen.getByText("Waiting for 2 more detectors.")).toBeInTheDocument()
    expect(screen.queryByText(/is below/)).not.toBeInTheDocument()
  })

  it.each([
    ["a deleted playbook", () => servePlaybooks([guardPlaybook]), "removed_playbook"],
    ["an observing playbook", () => servePlaybooks([{ ...guardPlaybook, mode: "observe" }]), "udp_guard"],
    ["failed configuration", () => controller.route("GET", "/v1/config/playbooks", () => failure(500)), "udp_guard"],
    ["configuration not permitted", () => controller.route("GET", "/v1/config/playbooks", () => failure(403)), "udp_guard"],
    ["loading configuration", () => controller.route("GET", "/v1/config/playbooks", () => deferred<Response>().promise), "udp_guard"],
    ["failed correlation configuration", () => { servePlaybooks([guardPlaybook]); controller.route("GET", "/v1/config/correlation", () => failure(500)) }, "udp_guard"],
  ] as const)("reports an unknown requirement for %s", async (_label, arrange, playbookName) => {
    arrange()
    serveGroup("grp-unknown", {
      ...openGroup,
      group_id: "grp-unknown",
      playbook_name: playbookName,
    })

    await renderPage("grp-unknown")

    expectUnknownRequirement()
  })

  it("describes a closed group without promising a recheck", async () => {
    servePlaybooks([guardPlaybook])
    serveGroup("grp-closed-met", {
      ...expiredGroup,
      group_id: "grp-closed-met",
      playbook_name: "udp_guard",
      source_count: 2,
      derived_confidence: 0.8,
      corroboration_met: false,
    })

    await renderPage("grp-closed-met")

    expect(screen.queryByText(/judged again/)).not.toBeInTheDocument()
    expect(
      screen.getByText("It closed with 2 detectors and confidence 0.80, meeting what this playbook needs now."),
    ).toBeInTheDocument()
  })

  it("describes what a closed group ended with instead of waiting", async () => {
    servePlaybooks([guardPlaybook])
    serveGroup("grp-closed-short", {
      ...expiredGroup,
      group_id: "grp-closed-short",
      playbook_name: "udp_guard",
      source_count: 1,
      derived_confidence: 0.45,
    })

    await renderPage("grp-closed-short")

    expect(screen.queryByText(/Waiting for/)).not.toBeInTheDocument()
    expect(
      screen.getByText("It closed with 1 of the 2 detectors and confidence 0.45 below the 0.60 this playbook needs now."),
    ).toBeInTheDocument()
  })

  it("says correlation is off instead of showing a requirement or wait", async () => {
    serveConfig({ ...sampleConfig, enabled: false })
    servePlaybooks([guardPlaybook])
    serveGroup("grp-off", {
      ...openGroup,
      group_id: "grp-off",
      playbook_name: "udp_guard",
    })

    await renderPage("grp-off")

    expect(screen.queryByText(/Waiting for/)).not.toBeInTheDocument()
    expect(screen.queryByText(/is below/)).not.toBeInTheDocument()
    expect(screen.getByText("Correlation is off, so reports are not held for a second detector.")).toBeInTheDocument()
    expect(fact("Confidence")).toHaveTextContent("Needed: Not applied")
    expect(fact("Detectors")).toHaveTextContent("Needed: Not applied")
  })

  it("says the group is judged again with the next report when requirements look met", async () => {
    servePlaybooks([guardPlaybook])
    serveGroup("grp-changed", {
      ...openGroup,
      group_id: "grp-changed",
      playbook_name: "udp_guard",
      source_count: 2,
      derived_confidence: 0.8,
      corroboration_met: false,
    })

    await renderPage("grp-changed")

    expect(
      screen.getByText("Both requirements look met. It is judged again with the next report."),
    ).toBeInTheDocument()
    expect(screen.queryByText(/Waiting for/)).not.toBeInTheDocument()
    expect(screen.queryByText(/is below/)).not.toBeInTheDocument()
  })

  it("renders bidirectional navigation links", async () => {
    serveGroup("grp-1", resolvedGroup)

    await renderPage("grp-1")

    // Back link
    expect(screen.getByRole("link", { name: "Attacks" })).toHaveAttribute("href", "/correlation/groups")

    expect(screen.getByRole("link", { name: "mit-001-aaaa-bbbb-cccc" })).toHaveAttribute("href", "/mitigations/mit-001-aaaa-bbbb-cccc")
    expect(screen.getByRole("link", { name: "203.0.113.10" })).toHaveAttribute("href", "/ip-history?ip=203.0.113.10")
    expect(screen.getByRole("link", { name: "fastnetmon" })).toHaveAttribute("href", "/events?id=evt-001-aaaa-bbbb-cccc")
  })

  it("keeps the attack when it cannot be read again, and says so", async () => {
    serveGroup("grp-1", resolvedGroup)
    const { mutate } = await renderPage("grp-1")
    serveGroup("grp-1", failure(502))
    await act(async () => { await mutate()(["signal-group", "grp-1"]).catch(() => {}) })
    expect(await screen.findByText("This attack could not be read again.")).toBeInTheDocument()
    expect(screen.getByRole("region", { name: "Reports" })).toBeInTheDocument()
  })
})
