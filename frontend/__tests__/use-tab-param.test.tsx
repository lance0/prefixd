import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { cleanup, fireEvent, screen } from "@testing-library/react"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useTabParam } from "@/hooks/use-tab-param"
import { renderApp } from "./support/fake-controller"

const renderAt = (url: string) => renderApp(<Harness />, { url, withoutAuth: true })

const TABS = ["settings", "playbooks", "alerting"] as const

function Harness() {
  const [tab, setTab] = useTabParam(TABS)

  return (
    <Tabs value={tab} onValueChange={setTab}>
      <TabsList>
        {TABS.map((t) => <TabsTrigger key={t} value={t}>{t}</TabsTrigger>)}
      </TabsList>
      {TABS.map((t) => <TabsContent key={t} value={t}>{t} panel</TabsContent>)}
    </Tabs>
  )
}

const replaceState = vi.spyOn(window.history, "replaceState")

beforeEach(() => { replaceState.mockClear() })

afterEach(cleanup)

describe("useTabParam", () => {
  it("opens the tab named in the URL", () => {
    renderAt("/config?tab=playbooks&ip=203.0.113.10")
    expect(screen.getByRole("tab", { name: "playbooks" })).toHaveAttribute("aria-selected", "true")
  })

  it("falls back to the first tab for a missing or unknown value", () => {
    renderAt("/config?tab=nope")
    expect(screen.getByRole("tab", { name: "settings" })).toHaveAttribute("aria-selected", "true")
  })

  it("activates the next panel on ArrowRight without Enter", async () => {
    renderApp(
      <Tabs defaultValue="settings">
        <TabsList>{TABS.map((tab) => <TabsTrigger key={tab} value={tab}>{tab}</TabsTrigger>)}</TabsList>
        {TABS.map((tab) => <TabsContent key={tab} value={tab}>{tab} panel</TabsContent>)}
      </Tabs>,
      { withoutAuth: true },
    )
    const first = screen.getByRole("tab", { name: "settings" })
    first.focus()
    fireEvent.keyDown(first, { key: "ArrowRight" })
    expect(await screen.findByRole("tabpanel", { name: "playbooks" })).toHaveTextContent("playbooks panel")
    expect(screen.getByRole("tab", { name: "playbooks" })).toHaveFocus()
  })

  it("writes the selection to the URL, keeps other params, and drops the default", () => {
    renderAt("/config?tab=playbooks&ip=203.0.113.10")
    fireEvent.click(screen.getByRole("tab", { name: "alerting" }))
    expect(replaceState).toHaveBeenLastCalledWith(null, "", "/config?tab=alerting&ip=203.0.113.10")
    fireEvent.click(screen.getByRole("tab", { name: "settings" }))
    expect(replaceState).toHaveBeenLastCalledWith(null, "", "/config?ip=203.0.113.10")
  })
})
