import { describe, it } from "vitest"
import type { ReactElement } from "react"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import { CacheTab } from "@/components/dashboard/correlation/cache-tab"
import { ConfigTab } from "@/components/dashboard/correlation/config-tab"
import { SignalsTab } from "@/components/dashboard/correlation/signals-tab"
import { useFakeController } from "./support/fake-controller"
import { installErrorRetryEnvironment, runRetryPanelTest } from "./support/error-retry-panels"

const controller = useFakeController()

installErrorRetryEnvironment()

const views: [string, number, () => ReactElement, string?][] = [
  ["alerting configuration", 1, () => <AlertingConfigPanel />],
  ["corroborator cache", 1, () => <CacheTab />],
  ["correlation settings, adapters and overrides", 3, () => <ConfigTab />],
  ["signal sources and recent groups", 2, () => <SignalsTab />],
]

describe("a panel whose retry fails again", { timeout: 15_000 }, () => {
  it.each(views)("keeps its error and focused Retry button: %s", async (_name, panels, view, url = "/") => {
    await runRetryPanelTest(controller, _name, panels, view, url)
  })
})
