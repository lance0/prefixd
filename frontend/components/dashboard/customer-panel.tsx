"use client"

import { useState, type ReactNode } from "react"
import Link from "next/link"
import { CircleDashed, Shield } from "lucide-react"
import { Heading, Id, MoreLink, PanelFrame, Statement, type PanelProps } from "@/components/dashboard/details"
import { addressHref } from "@/components/dashboard/event-detail-panel"
import { ReportRate, ReportResult } from "@/components/dashboard/report-parts"
import { Ago, RuleEnd, StatusDot, StatusIcon, StatusWord } from "@/components/dashboard/rule-parts"
import type { CustomerFacts } from "@/components/dashboard/use-customers"
import { useConfigPlaybooks, useDiversions } from "@/hooks/use-api"
import type { ConfigCustomer, ConfigService } from "@/lib/api"
import { diversionWords } from "@/lib/diversion"
import { playbookHref } from "@/lib/playbook-words"
import { actionWords, vectorName } from "@/lib/rule-row"

const FIRST = 5

const number = (value: number) => value.toLocaleString("en-US")

/** The first ones, and the rest when somebody asks for them. */
function Several<T>({ all, first = FIRST, what, children }: { all: T[]; first?: number; what: string; children: (one: T, index: number) => ReactNode }) {
  const [isOpen, setIsOpen] = useState(false)

  return (
    <>
      <ul className="-mt-1">{(isOpen ? all : all.slice(0, first)).map(children)}</ul>
      {all.length > first ? <button type="button" aria-expanded={isOpen} onClick={() => setIsOpen(!isOpen)} className="rounded-sm py-0.5 text-muted-foreground underline underline-offset-4 hover:text-foreground">{isOpen ? `Only the first ${first}` : `All ${number(all.length)} ${what}`}</button> : null}
    </>
  )
}

const TARGET = "min-w-0 rounded-sm font-mono text-[13px] underline-offset-4 wrap-anywhere hover:underline"

function Rules({ id, facts: { rules, isLoading } }: { id: string; facts: CustomerFacts }) {
  const { data, error } = useDiversions()
  const own = rules?.get(id) ?? []
  const diverted = (data ?? []).filter((row) => row.customer_id === id)

  return (
    <section aria-label="Active rules">
      <Heading aside={own.length > 0 ? number(own.length) : null}>Active rules</Heading>
      {!rules ? <p className="text-muted-foreground">{isLoading ? "Reading the rules…" : "Not known now, because the rules could not be read."}</p> : own.length === 0 ? <p className="text-muted-foreground">None right now.</p> : (
        <Several all={own} what="rules">
          {(row) => (
            <li key={row.id} className="grid grid-cols-[1fr_auto] items-baseline gap-x-3 py-1">
              <span className="flex min-w-0 items-baseline gap-2"><StatusDot tone={row.tone} className="self-center" /><Link href={`/mitigations/${row.id}`} className={TARGET}>{row.address}</Link></span>
              <RuleEnd row={row} />
              <span className="col-span-2 pl-4 text-muted-foreground"><StatusWord row={row} /> · {actionWords(row.mitigation)} · {vectorName(row.mitigation.vector)}</span>
            </li>
          )}
        </Several>
      )}
      {error ? <p className="mt-1 text-muted-foreground">Whether an address is diverted to a scrubber is not known.</p> : diverted.map((row) => (
        <p key={row.id} className="mt-1"><Link href={`/scrubbers#diversion-${row.id}`} className={TARGET}>{row.rule.nlri.dst_prefix}</Link> <span className="text-muted-foreground">Diversion to {row.profile.id}: {diversionWords(row).label.toLowerCase()}</span></p>
      ))}
    </section>
  )
}

/** The newest report about each address, and how many there were. */
function Reports({ id, facts: { reports, isCut, span, isLoading } }: { id: string; facts: CustomerFacts }) {
  const own = [...Map.groupBy(reports?.get(id) ?? [], ({ victim_ip }) => victim_ip).values()]

  return (
    <section aria-label="Last reports">
      <Heading aside={own.length > 0 ? `in ${span}` : null}>Last reports</Heading>
      {!reports ? <p className="text-muted-foreground">{isLoading ? "Reading the reports…" : "Not known now, because the reports could not be read."}</p>
        : own.length === 0 ? <p className="text-pretty text-muted-foreground">None in the last {span}.{isCut ? " Only the newest 1,000 reports are read here." : ""}</p> : (
          <Several all={own} what="addresses">
            {(all) => {
              const [report] = all

              return (
                <li key={report.event_id} className="grid grid-cols-[1fr_auto] items-baseline gap-x-3 py-1">
                  <span className="flex min-w-0 flex-wrap items-baseline gap-x-2">
                    <Link href={`/events?id=${encodeURIComponent(report.event_id)}`} className={TARGET}>{report.victim_ip}</Link>
                    {all.length > 1 ? <Link href={addressHref(report.victim_ip) ?? ""} title="History of this address" className="rounded-sm text-muted-foreground underline-offset-4 hover:underline">{number(all.length)} reports</Link> : null}
                  </span>
                  <span className="text-right text-muted-foreground"><Ago at={report.ingested_at} /></span>
                  <span className="min-w-0 text-muted-foreground"><ReportResult event={report} className="inline-flex" /></span>
                  <span className="text-right text-muted-foreground"><ReportRate event={report} /></span>
                </li>
              )
            }}
          </Several>
        )}
    </section>
  )
}

/** The destination ports that a rule from a report may name. */
function portWords({ allowed_ports: { tcp = [], udp = [] } }: ConfigService): string {
  if (tcp.length + udp.length === 0) return "Rules may name any port"

  return `Rules may name ${tcp.length > 0 ? `TCP ${tcp.join(", ")}` : "any TCP port"} and ${udp.length > 0 ? `UDP ${udp.join(", ")}` : "any UDP port"}`
}

function Services({ services }: { services: ConfigService[] }) {
  if (services.length === 0) return null

  return (
    <section aria-label="Services">
      <Heading aside={services.length > 1 ? number(services.length) : null}>Services</Heading>
      <Several all={services} first={8} what="services">
        {(service, index) => (
          <li key={`${service.service_id} ${index}`} className="border-t py-2.5 first:border-t-0 first:pt-1">
            <p className="flex items-baseline justify-between gap-3"><span className="min-w-0 wrap-anywhere">{service.name}</span><span className="shrink-0 font-mono text-xs text-muted-foreground">{service.service_id}</span></p>
            <p className="text-pretty text-muted-foreground">{portWords(service)}</p>
            {service.assets.length === 0 ? <p className="text-muted-foreground">No address</p> : (
              <div className="mt-1.5"><Several all={service.assets} what="addresses">
                {({ ip, role }, place) => <li key={`${ip} ${place}`} className="flex items-baseline justify-between gap-3 py-0.5"><Link href={addressHref(ip) ?? ""} title="History of this address" className={TARGET}>{ip}</Link><span className="shrink-0 text-muted-foreground">{role}</span></li>}
              </Several></div>
            )}
          </li>
        )}
      </Several>
    </section>
  )
}

/** Which playbooks answer only reports about this customer. */
function Playbooks({ id }: { id: string }) {
  const { data, error } = useConfigPlaybooks()
  const own = data?.playbooks.filter(({ match }) => match.customer_id === id) ?? []

  if (error) return <p className="text-muted-foreground">Which playbooks are only for this customer could not be read.</p>

  if (own.length === 0) return null

  return (
    <section aria-label="Playbooks only for this customer">
      <Heading>Playbooks only for this customer</Heading>
      <ul>{own.map(({ name }) => <li key={name} className="py-0.5"><Link href={playbookHref(name)} className={`${TARGET} underline`}>{name}</Link></li>)}</ul>
    </section>
  )
}

/** Everything the inventory says about one customer, and what happens at its addresses now. */
export function CustomerPanel({ customer: { customer_id: id, name, prefixes, services }, facts, ...props }: PanelProps & { customer: ConfigCustomer; facts: CustomerFacts }) {
  const addresses = services.reduce((sum, { assets }) => sum + assets.length, 0)

  return (
    <PanelFrame {...props} title={name} isAddress={false} note={<Id name="the customer ID">{id}</Id>}>
      {prefixes.length === 0 ? (
        <Statement
          icon={<StatusIcon tone="warn" className="mt-0.5" />}
          lead="It has no prefix"
          rest={addresses > 0 ? `Only the ${addresses === 1 ? "one address" : `${number(addresses)} addresses`} of its services count as its own. A report about another one makes no rule.` : "No address counts as its own, so no report makes a rule for it."}
        />
      ) : null}
      <Rules id={id} facts={facts} />
      <Reports id={id} facts={facts} />
      {prefixes.length > 0 ? (
        <section aria-label="Prefixes">
          <Heading aside={prefixes.length > 1 ? number(prefixes.length) : null}>Prefixes</Heading>
          <Several all={prefixes} first={8} what="prefixes">{(prefix, index) => <li key={`${prefix} ${index}`} className="py-0.5 font-mono text-[13px] wrap-anywhere">{prefix}</li>}</Several>
        </section>
      ) : null}
      <Services services={services} />
      <Playbooks id={id} />
      <nav aria-label="More about this customer" className="space-y-1.5">
        <MoreLink icon={Shield} href={`/mitigations?ip=${encodeURIComponent(id)}`}>Search the rules for {id}</MoreLink>
      </nav>
    </PanelFrame>
  )
}

export function NoCustomerPanel({ id, ...props }: PanelProps & { id: string }) {
  return (
    <PanelFrame {...props} title="Customer" isAddress={false} note={<span className="font-mono text-xs wrap-anywhere">{id}</span>}>
      <Statement icon={<CircleDashed aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead="There is no customer with this ID." rest="It can have been removed from the inventory, or it has another ID now." />
    </PanelFrame>
  )
}
