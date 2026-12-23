// @vitest-environment node

import { readFileSync } from "node:fs"
import { describe, expect, it } from "vitest"
import { alertingText, destSummary, envOf } from "@/lib/alert-destinations"
import { NEVER_SENT, NEWS, newsLabel, newsWords, OPERATIONS_NEWS, otherNews, TEST_EVENT } from "@/lib/alert-news"

const choices = NEWS.flatMap(({ news }) => news.map(({ event }) => event))

describe("the words for the news", () => {
  it("know every event of the controller, and no other one", () => {
    const source = readFileSync(new URL("../../src/alerting/mod.rs", import.meta.url), "utf8")
    const type = /pub enum AlertEventType \{([\s\S]*?)\n\}/.exec(source)?.[1] ?? ""
    const events = [...type.matchAll(/rename = "([^"]+)"/g)].map(([, name]) => name)
    expect(events).toContain("event.not_owned")
    expect([...choices, ...OPERATIONS_NEWS.map(({ event }) => event), ...NEVER_SENT, TEST_EVENT].sort()).toEqual([...events].sort())
  })

  it("show an event without words by its name", () => {
    expect(newsLabel("mitigation.created")).toBe("New rule")
    expect(newsLabel("attack.started")).toBe("attack.started")
    expect(otherNews(["mitigation.created", "attack.started", "config.reloaded"])).toEqual(["attack.started", "config.reloaded"])
    expect(newsWords(["attack.started", "mitigation.expired"])).toBe("Rule ran out, attack.started")
  })

  it("say what no choice, every choice and a choice of nothing mean", () => {
    expect(newsWords([])).toBe("All about rules and attacks")
    expect(newsWords(choices)).toBe("All about rules and attacks")
    expect(newsWords(["event.not_owned", "mitigation.created"])).toBe("New rule, attack on an unlisted address")
    expect(newsWords(["config.reloaded", "guardrail.rejected"])).toBe("Nothing that prefixd sends")
  })
})

describe("a destination", () => {
  it("is told apart by what is no secret", () => {
    expect(destSummary({ type: "slack", webhook_url: "***", channel: "#alerts" })).toBe("#alerts")
    expect(destSummary({ type: "telegram", bot_token: "***", chat_id: "-100" })).toBe("Chat -100")
    expect(destSummary({ type: "pagerduty", routing_key: "***", events_url: "https://events.example.net/v2/enqueue" })).toBe("events.example.net")
    expect(destSummary({ type: "opsgenie", api_key: "***", region: "eu" })).toBe("EU region")
    expect(destSummary({ type: "generic", url: "https://user:pass@example.net/hook" })).toBeNull()
    expect(destSummary({ type: "discord", webhook_url: "https://example.net/secret" })).toBeNull()
  })

  it("names the variable of a secret", () => {
    const dest = { type: "slack" as const, webhook_url: "***", webhook_url_env: "SLACK_URL" }
    expect(envOf(dest, "webhook_url")).toBe("SLACK_URL")
    expect(envOf(dest, "secret")).toBeNull()
  })

  it("hides typed secrets in the text of a draft and names them", () => {
    const { text, retype } = alertingText({ destinations: [{ type: "generic", url: "https://example.net/typed", secret: "***", headers: { "X-Token": "typed-too" } }], events: [] })
    expect(text).not.toContain("typed-too")
    expect(text).not.toContain("example.net")
    expect(retype).toEqual(["Generic webhook 1 URL", "Generic webhook 1 X-Token header"])
  })
})
