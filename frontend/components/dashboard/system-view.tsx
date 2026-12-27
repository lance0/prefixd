"use client"

import { Fragment, useId, useState, type ReactNode } from "react"
import Link from "next/link"
import { Activity, CalendarClock, EyeOff, Eye, GitCommitHorizontal, Hash, KeyRound, MapPin, Power, RadioTower, Timer, ToggleRight, Waypoints, Zap } from "lucide-react"
import { useAutomationSwitch } from "@/components/dashboard/automation-switch"
import { Block } from "@/components/dashboard/block"
import { useWarnings, WarningText } from "@/components/dashboard/controller-strip"
import { Fact, Id, Several, Statement } from "@/components/dashboard/details"
import { databaseText, incidentText } from "@/components/dashboard/live-panel"
import { LocalFlowSpecInventory } from "@/components/dashboard/local-flowspec-inventory"
import { readiness } from "@/components/dashboard/overview/parts"
import { PageHeader } from "@/components/dashboard/page-header"
import { Ago, StatusDot, StatusIcon } from "@/components/dashboard/rule-parts"
import { EmptyState, ErrorState, LoadingRows } from "@/components/dashboard/states"
import { operationsCauseText, operationsKindLabel } from "@/components/dashboard/status-pill"
import { UpdateCheck } from "@/components/dashboard/update-check"
import { useReload } from "@/components/dashboard/use-reload"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { useConfigSettings, useHealthDetail, useHealthPeers, usePops, useStats } from "@/hooks/use-api"
import { apiErrorMessage, type HealthResponse } from "@/lib/api"
import { formatControllerBuild } from "@/lib/controller-build"
import { formatControllerUptime } from "@/lib/format"
import { playbookHref } from "@/lib/playbook-words"
import { routersVerdict, routerSessions, routerWords, type RouterRow } from "@/lib/router-sessions"
import type { Tone } from "@/lib/rule-row"
import { cn } from "@/lib/utils"

const TITLE = { title: "System", note: "Whether this controller works, what it may do, and what it is connected to." }
const LINK = "rounded-sm py-0.5 underline underline-offset-4"
const MONO = "font-mono text-[0.8125rem]"

const number = (value: number) => value.toLocaleString("en-US")

/** Quiet words below the answer. */
const More = ({ children }: { children: ReactNode }) => <span className="block text-pretty text-muted-foreground">{children}</span>

/** The page about the controller itself. */
export function SystemView() {
  const reload = useReload()
  const { data, error, isStale, mutate } = useHealthDetail()
  // What an old answer says may be wrong by now, so nothing of it stays.
  const health = error || isStale ? undefined : data
  const automation = useAutomationSwitch(health)

  return (
    <div className="grid gap-4">
      {reload.dialog}
      {automation.dialog}
      <div className="space-y-2">
        <PageHeader {...TITLE} actions={reload.button} />
        {reload.result}
      </div>
      {health ? (
        <>
          <Health health={health} />
          <div className="grid items-start gap-4 lg:grid-cols-2">
            <div className="space-y-4">
              <Controller health={health} automationSwitch={automation} />
              <Locations own={health.pop} />
            </div>
            <div className="space-y-4">
              <Speaker health={health} />
              <Routers health={health} />
            </div>
          </div>
        </>
      ) : (
        <>
          <Card className="gap-0 py-0">
            {error || isStale ? (
              <ErrorState
                title={error ? "The controller could not be reached" : "Health observation is stale"}
                detail="This does not mean the service is down. Its state, the speaker and the routers are not known now. Retrying automatically; retry now, or check that the controller is reachable."
                onRetry={() => { void mutate() }}
              />
            ) : <LoadingRows label="Loading the state of the controller" rows={5} />}
          </Card>
          <Locations own={undefined} />
        </>
      )}
      <OnDemand title="Running settings" note="What the controller uses now, without its secrets" what="running settings"><Settings /></OnDemand>
      <OnDemand title="Rules on the speaker" note="Read from the speaker itself, not from the database" what="speaker rules"><LocalFlowSpecInventory /></OnDemand>
    </div>
  )
}

const INCIDENT_TONE: Record<string, Tone> = { ok: "ok", degraded: "warn" }

/** Whether something is wrong, and where. */
function Health({ health }: { health: HealthResponse }) {
  const warnings = useWarnings()
  const { formatTime } = useTimeFormat()
  const incidents = health.operations?.incidents ?? []
  const isHealthy = health.status === "healthy"
  const isDatabaseUp = health.database === "connected"

  const checks = [
    { label: "Database", value: databaseText(health), tone: isDatabaseUp ? "ok" : "bad" },
    ...readiness(health),
    { label: "Incident check", value: incidentText(health), tone: INCIDENT_TONE[health.operations?.status ?? ""] ?? "muted" },
  ] satisfies { label: string; value: string; tone: Tone }[]

  return (
    <Card role="region" aria-label="Health" className="gap-0 py-0">
      <div role="status" className="space-y-3 px-4 py-4">
        {warnings.length > 0 ? (
          <ul className="space-y-2.5">
            {warnings.map((warning) => <li key={warning.id} className="flex gap-2.5 text-pretty wrap-anywhere"><StatusIcon tone={warning.serious ? "bad" : "warn"} className="mt-0.5" /><span><WarningText {...warning} /></span></li>)}
          </ul>
        ) : isHealthy ? <Statement icon={<StatusIcon tone="ok" className="mt-0.5" />} lead="No problem is known" rest="The controller checks this all the time, and every page shows it when something is wrong." />
          : <Statement icon={<StatusIcon tone="warn" className="mt-0.5" />} lead={`The controller says that it is ${health.status}`} rest="It gives no reason." />}
      </div>
      <dl className="flex flex-wrap gap-px border-t bg-border">
        {checks.map(({ label, value, tone }) => (
          <div key={label} className="grow basis-36 bg-card px-4 py-3">
            <dt className="text-xs text-muted-foreground">{label}</dt>
            <dd className="mt-1 flex items-center gap-2"><StatusDot tone={tone} />{value}</dd>
          </div>
        ))}
      </dl>
      {incidents.map((incident) => (
        <dl key={incident.incident_id} className="border-t px-4 py-2.5" aria-label={`Open ${incident.kind} incident`}>
          <Fact icon={Activity} label="Class">{operationsKindLabel(incident.kind)}</Fact>
          <Fact icon={Zap} label="Causes">{operationsCauseText(incident.causes)}</Fact>
          {incident.detail ? <Fact icon={RadioTower} label="Detail">{incident.detail}</Fact> : null}
          <Fact icon={CalendarClock} label="Opened"><time dateTime={incident.opened_at}>{formatTime(incident.opened_at)}</time> <span className="text-muted-foreground">(<Ago at={incident.opened_at} />)</span></Fact>
          <Fact icon={CalendarClock} label="Last change"><time dateTime={incident.updated_at}>{formatTime(incident.updated_at)}</time> <span className="text-muted-foreground">(<Ago at={incident.updated_at} />)</span></Fact>
          <Fact icon={Hash} label="Incident"><Id name="the incident ID">{incident.incident_id}</Id></Fact>
        </dl>
      ))}
    </Card>
  )
}

/** What it does with a report, in words. */
function modeOf({ status, mode }: HealthResponse): [string, string] {
  if (status === "standby") return ["Standby", "Another controller is in charge. This one changes nothing."]

  if (mode === "enforced") return ["Enforced", "It sends rules to the speaker."]

  return mode === "dry-run" ? ["Dry run", "It works out rules, but sends none."] : ["Not known", "The controller did not say."]
}

const SIGN_IN = new Map([
  ["credentials", ["Accounts and tokens", "Everybody signs in, and each program has a token."]],
  ["mtls", ["Client certificates", "Accounts and tokens are not used."]],
  ["none", ["Off", "Everybody who reaches it can change rules and settings."]],
])

/** Which one it is, and what it is allowed to do. */
function Controller({ health, automationSwitch }: { health: HealthResponse; automationSwitch: { button: ReactNode; result: ReactNode } }) {
  const { version, build, pop, uptime_seconds: uptime, automation, observing_playbooks: observing = [] } = health
  const [mode, modeRest] = modeOf(health)
  const [signIn, signInRest] = SIGN_IN.get(health.auth_mode) ?? ["Not known", ""]

  return (
    <Block title="This controller">
      <dl className="px-4 py-2.5">
        <Fact icon={ToggleRight} label="Mode">{mode}<More>{modeRest}</More></Fact>
        <Fact icon={Zap} label="Automation">
          {automation?.state === "active" ? "On" : automation?.state === "paused" ? "Paused" : "Not known"}
          <More>{automation?.state === "active" ? "Reports of the detectors can make rules." : automation?.state === "paused" ? "Only people make rules now." : automation ? "The controller could not read it. Detectors may be adding nothing." : "The controller did not say."}</More>
          <span role="status" className="mt-1 block text-pretty text-warning empty:hidden">{automationSwitch.result}</span>
          {automationSwitch.button ? <span className="mt-2 block">{automationSwitch.button}</span> : null}
        </Fact>
        <Fact icon={MapPin} label="Location"><span className={MONO}>{pop}</span></Fact>
        <Fact icon={KeyRound} label="Sign-in">{signIn}{signInRest ? <More>{signInRest}</More> : null}</Fact>
        {observing.length > 0 ? (
          <Fact icon={Eye} label="Only observing">
            <ul aria-label="Observing playbooks">{observing.map((name) => <li key={name}><Link href={playbookHref(name)} className={cn(MONO, LINK, "wrap-anywhere")}>{name}</Link></li>)}</ul>
            <More>{observing.length === 1 ? "This playbook makes" : "These playbooks make"} no rules.</More>
          </Fact>
        ) : null}
        <Fact icon={Hash} label="Version"><span className={MONO}>{version || "Not known"}</span></Fact>
        <Fact icon={GitCommitHorizontal} label="Build"><span className={MONO}>{formatControllerBuild(build)}</span></Fact>
        <Fact icon={Timer} label="Running for"><span className="tabular-nums">{formatControllerUptime(uptime)}</span></Fact>
      </dl>
      <div className="border-t px-4 py-3">
        {version ? <UpdateCheck currentVersion={version} /> : <p className="text-pretty text-muted-foreground">Controller did not report a version. Cannot check for updates.</p>}
      </div>
    </Block>
  )
}

/** The lease in words: whether the rules go away by themselves when the controller is gone. */
function leaseOf(speaker: HealthResponse["speaker"]): [string, string] {
  if (!speaker) return ["Not known", "The controller did not say."]

  switch (speaker.lease?.state) {
    case undefined:
      return ["None", "Rules can stay on the speaker when the controller stops, also after their end."]
    case "none":
      return ["None yet", "The controller has not taken one."]
    case "live":
      return speaker.lease?.renewal_overdue ? ["Renewal is overdue", "Leased rules can end early."] : ["Renewed", "Leased rules end by themselves soon after the controller stops."]
    case "renewal_failing":
      return ["Renewal is failing", "Leased rules can end early."]
    case "estimate_lapsed":
      return ["Probably over", "The speaker has not confirmed it. Leased rules can be gone."]
    case "expired":
      return ["Over", "Leased rules can be gone from the speaker."]
    case "not_renewing":
      return ["Not renewed", "A dry run never renews it. Leased rules can end early."]
    case "standby":
      return ["Not known", "This controller does not renew it now. Another one may."]
    default:
      return ["Not known", "Leased rules can be gone from the speaker."]
  }
}

function Speaker({ health: { speaker, gobgp } }: { health: HealthResponse }) {
  const { formatTime } = useTimeFormat()
  const daemon = speaker?.daemon
  const isRead = daemon?.status === "observed"
  const [lease, leaseRest] = leaseOf(speaker)
  const can = speaker?.capabilities

  const missing = [
    ...(can?.rule_reader === false ? ["which rules it holds"] : []),
    ...(can?.peer_observer === false || gobgp.status === "unsupported" ? ["which routers are connected"] : []),
    ...(can?.flowspec_export === false ? ["which routers it sent a rule to"] : []),
    ...(can?.blackhole_export === false ? ["which routers it sent a blackhole to"] : []),
  ]

  return (
    <Block title="Speaker" note="It holds the BGP sessions">
      <dl className="px-4 py-2.5">
        <Fact icon={RadioTower} label="Kind"><span className={MONO}>{speaker?.backend ?? "Not known"}</span></Fact>
        <Fact icon={Power} label="State">
          {!isRead ? (daemon?.status === "error" ? <><span className="text-destructive">Could not be read</span><More>The last read of its own health failed.</More></> : <>Not known<More>{daemon ? "This speaker does not report its own health." : "The controller did not say."}</More></>)
            : daemon.ready === false ? <span className="font-medium text-destructive">Not ready</span> : daemon.ready === true ? "Ready" : "Not known"}
          {isRead && daemon.observed_at ? <More>Read at <time dateTime={daemon.observed_at} className="tabular-nums">{formatTime(daemon.observed_at)}</time></More> : null}
        </Fact>
        {isRead ? (
          <>
            <Fact icon={Hash} label="Version">{daemon.version === null ? "Not known" : <span className={MONO}>{daemon.version}</span>}</Fact>
            <Fact icon={Timer} label="Running for"><span className="tabular-nums">{daemon.uptime_seconds === null ? "Not known" : formatControllerUptime(daemon.uptime_seconds)}</span></Fact>
          </>
        ) : null}
        <Fact icon={CalendarClock} label="Lease">{lease}<More>{leaseRest}</More></Fact>
        {missing.length > 0 ? (
          <Fact icon={EyeOff} label="Can't tell"><ul>{missing.map((what) => <li key={what}>{what[0].toUpperCase() + what.slice(1)}</li>)}</ul></Fact>
        ) : null}
      </dl>
    </Block>
  )
}

/** An address that breaks between its groups, not inside one. */
const Breakable = ({ children }: { children: string }) => children.split(/(?<=:)/).map((part, index) => <Fragment key={index}>{index > 0 ? <wbr /> : null}{part}</Fragment>)

function Router({ row }: { row: RouterRow }) {
  const { peer, name, address, sessionAge } = row
  const { tone, word, why } = routerWords(row)
  const also = [...new Set([peer, address])].filter((text) => text !== undefined && text !== name)

  return (
    <li className="border-t px-4 py-2.5 first:border-t-0">
      <p className={cn(MONO, "font-medium wrap-anywhere")}><Breakable>{name}</Breakable></p>
      {also.map((text) => <p key={text} className="font-mono text-xs text-muted-foreground wrap-anywhere"><Breakable>{text ?? ""}</Breakable></p>)}
      <p className="mt-0.5 flex items-center justify-between gap-4">
        <span className={cn("flex items-center gap-2", tone === "bad" && "font-medium text-destructive")}><StatusDot tone={tone} />{word}</span>
        {sessionAge === undefined ? null : <span className="whitespace-nowrap text-muted-foreground tabular-nums">for {formatControllerUptime(sessionAge)}</span>}
      </p>
      {why ? <p className="text-pretty text-muted-foreground">{why}</p> : null}
    </li>
  )
}

/** Each router and its session, from the freshest read there is. */
function Routers({ health }: { health: HealthResponse }) {
  const query = useHealthPeers(true)
  const peers = query.error || query.isStale ? undefined : query.data
  const sessions = routerSessions(health, peers)
  const { tone, lead, rest } = routersVerdict(sessions)
  const hasRows = sessions.verdict === "up" || sessions.verdict === "down" || sessions.verdict === "disabled"
  const isPartial = hasRows && peers?.status !== "observed" && (Boolean(query.error) || query.isStale || peers !== undefined)

  return (
    <Block title="Routers">
      <div role="status" className="px-4 py-3.5">
        <Statement icon={<StatusIcon tone={tone} className="mt-0.5" />} lead={lead} rest={sessions.verdict === "error" && health.gobgp.error ? `${health.gobgp.error}. ${rest}` : rest} />
      </div>
      {hasRows && sessions.rows.length > 0 ? <div className="border-t px-0 pt-1 [&>button]:mx-4 [&>button]:mb-3"><Several all={sessions.rows} first={10} what="routers">{(row) => <Router key={row.peer} row={row} />}</Several></div> : null}
      <p className="border-t px-4 py-3 text-pretty text-muted-foreground">
        {isPartial ? "How long each session is up could not be read. " : null}A connected router is no proof that it has a rule or applies it.
      </p>
    </Block>
  )
}

/** Where controllers that share this database are, as far as they had a rule. */
function Locations({ own }: { own: string | undefined }) {
  const pops = usePops()
  const stats = useStats()
  const totals = stats.error ? null : stats.data

  return (
    <Block title="Locations" note="Every location with a rule in this database">
      {pops.error ? <ErrorState title="The locations could not be loaded" onRetry={() => { void pops.mutate() }} />
        : !pops.data ? <LoadingRows label="Loading the locations" rows={1} />
          : pops.data.length === 0 ? <EmptyState title="No location yet" description="A location is listed once this database has a rule for it." />
            : (
              <ul>
                {pops.data.map(({ pop, active_mitigations: active }) => (
                  <li key={pop} className="flex min-h-12 flex-wrap items-center justify-between gap-x-4 border-t px-4 py-2 first:border-t-0">
                    <span className="flex min-w-0 items-center gap-2"><Waypoints aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground" /><span className={cn(MONO, "truncate")}>{pop}</span>{pop === own ? <span className="text-muted-foreground">this controller</span> : null}</span>
                    <span className="shrink-0 text-muted-foreground tabular-nums">{number(active)} active {active === 1 ? "rule" : "rules"}</span>
                  </li>
                ))}
              </ul>
            )}
      {stats.error ? <div className="border-t"><ErrorState title="Unable to load usage" detail="How many rules and reports are stored is not known." onRetry={() => { void stats.mutate() }} /></div>
        : totals ? <p className="border-t px-4 py-3 text-muted-foreground tabular-nums">{number(totals.total_mitigations)} rules and {number(totals.total_events)} reports are stored.</p> : null}
    </Block>
  )
}

/** Something that is only loaded when somebody opens it. */
function OnDemand({ title, note, what, children }: { title: string; note: string; what: string; children: ReactNode }) {
  const id = useId()
  const [isOpen, setIsOpen] = useState(false)

  return (
    <Card role="region" aria-label={title} className="gap-0 py-0">
      <div className="flex min-h-13 flex-wrap items-center gap-x-3 px-4 py-2">
        <div className="min-w-0 flex-1 basis-28 sm:flex sm:flex-wrap sm:gap-x-3">
          <h2 className="font-medium">{title}</h2>
          <p className="text-pretty text-muted-foreground">{note}</p>
        </div>
        <Button variant="outline" size="sm" aria-expanded={isOpen} aria-controls={id} aria-label={`${isOpen ? "Hide" : "Show"} ${what}`} onClick={() => setIsOpen(!isOpen)}>{isOpen ? "Hide" : "Show"}</Button>
      </div>
      <div id={id} className="border-t empty:hidden">{isOpen ? children : null}</div>
    </Card>
  )
}

/** The configuration that the controller runs, without its secrets. */
function Settings() {
  const { formatTime } = useTimeFormat()
  const { data, error, mutate } = useConfigSettings()

  if (error) return <ErrorState title="The settings could not be loaded" detail={apiErrorMessage(error, "The controller keeps its running configuration; retry, or check that it is reachable.")} onRetry={() => { void mutate() }} />

  if (!data) return <LoadingRows label="Loading settings" />

  return (
    <>
      <p className="px-4 pt-3 text-muted-foreground"><span className={MONO}>prefixd.yaml</span>, loaded <time dateTime={data.loaded_at} className="tabular-nums">{formatTime(data.loaded_at)}</time></p>
      <pre tabIndex={0} aria-label="Running settings" className="m-4 max-h-150 overflow-auto rounded-lg bg-muted/50 p-4 font-mono text-xs whitespace-pre-wrap">{JSON.stringify(data.settings, null, 2)}</pre>
    </>
  )
}
