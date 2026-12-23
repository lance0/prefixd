import { describe, it } from "vitest"
import type { ReactElement } from "react"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import { useFakeController } from "./support/fake-controller"
import { installErrorRetryEnvironment, runRetryPanelTest } from "./support/error-retry-panels"

const controller = useFakeController()

installErrorRetryEnvironment()

const views: [string, number, () => ReactElement, string?][] = [
  ["alerting configuration", 1, () => <AlertingConfigPanel />],
  ["detectors", 1, () => <CorrelationPage />, "/correlation"],
]

describe("a panel whose retry fails again", { timeout: 15_000 }, () => {
  it.each(views)("keeps its error and focused Retry button: %s", async (_name, panels, view, url = "/") => {
    await runRetryPanelTest(controller, _name, panels, view, url)
  })
})
