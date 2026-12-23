import { describe, it } from "vitest"
import type { ReactElement } from "react"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import { RuleTimeline } from "@/components/dashboard/rule-timeline"
import { useFakeController } from "./support/fake-controller"
import { installErrorRetryEnvironment, mitigation, page, runRetryPanelTest } from "./support/error-retry-panels"

const controller = useFakeController()

installErrorRetryEnvironment()

const views: [string, number, () => ReactElement, string?][] = [
  ["mitigation detail", 1, () => page(<MitigationDetailPage params={Promise.resolve({ id: mitigation.mitigation_id })} />)],
  ["what happened to a rule", 1, () => <RuleTimeline mitigation={mitigation} now={0} />],
]

describe("a panel whose retry fails again", { timeout: 15_000 }, () => {
  it.each(views)("keeps its error and focused Retry button: %s", async (_name, panels, view, url = "/") => {
    await runRetryPanelTest(controller, _name, panels, view, url)
  })
})
