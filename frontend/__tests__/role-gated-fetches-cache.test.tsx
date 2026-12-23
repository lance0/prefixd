import { beforeEach, describe, expect, it } from "vitest"
import { fireEvent, screen, waitFor } from "@testing-library/react"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import { sampleConfig, serveConfig } from "./support/correlation"
import { serveDetectorReads } from "./support/detectors"
import { useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, windowWidth } from "./support/list-page"
import { CACHE, roleGatedTools } from "./support/role-gated-fetches"

const controller = useFakeController()
const { renderAs } = roleGatedTools(controller)

beforeEach(() => {
  windowWidth(1440)
  serveDetectorReads(controller)
  serveConfig(controller, { ...sampleConfig, sources: { cpu: { weight: 1, type: "telemetry", confidence_mapping: {}, mode: "corroborating", match_dimensions: ["pop"] } } })
})

async function openCpu() {
  await waitFor(() => expect(itemIds()).toContain("cpu"))
  fireEvent.click(itemButton("cpu"))
}

describe("the waiting signals of a confirming detector", () => {
  it.each(["viewer", "operator"] as const)("are not requested for %s", async (role) => {
    await renderAs(role, <CorrelationPage />, "/correlation")
    await openCpu()

    expect(screen.getByText("The same POP")).toBeInTheDocument()
    expect(screen.queryByText("Waiting for an attack to confirm")).not.toBeInTheDocument()
    expect(controller.calls("GET", CACHE)).toHaveLength(0)
  })

  it("are there for an admin", async () => {
    await renderAs("admin", <CorrelationPage />, "/correlation")
    await openCpu()

    await waitFor(() => expect(controller.calls("GET", CACHE)).toHaveLength(1))
    expect(await screen.findByText("None right now.")).toBeInTheDocument()
  })
})
