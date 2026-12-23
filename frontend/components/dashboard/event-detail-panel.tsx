"use client"

import { useRef, useState, type RefObject } from "react"
import { X, Copy, Check, ExternalLink } from "lucide-react"
import Link from "next/link"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogClose, DialogContent, DialogTitle } from "@/components/ui/dialog"
import { AttackPill, EventOutcomePill, Tag } from "./status-pill"
import { EventPortCoverage } from "./event-port-coverage"
import { Field, FieldList } from "./field"
import { ConfidenceBar } from "./confidence-bar"
import type { Event } from "@/lib/api"
import { copyText } from "@/lib/clipboard"
import { toast } from "@/components/ui/toast"
import { cn } from "@/lib/utils"
import { isConfidence } from "@/lib/confidence"
import { MISSING, formatBps, formatPps, formatRelative } from "@/lib/format"
import { useTimeFormat } from "@/components/time-zone-provider"

interface EventDetailPanelProps {
  event: Event | null
  onClose: () => void
  /** Receives focus on close when the opener is gone, such as after a direct link or a live-list removal. */
  fallbackFocusRef?: RefObject<HTMLElement | null>
}

function protocolName(proto: number | null): string {
  if (proto === null) return MISSING

  switch (proto) {
    case 1: return "ICMP (1)"
    case 6: return "TCP (6)"
    case 17: return "UDP (17)"
    default: return `${proto}`
  }
}

function parsePorts(portsJson: string): number[] {
  try {
    // SAFETY: the controller writes a list of port numbers, or null.
    return (JSON.parse(portsJson) as number[] | null) || []
  } catch {
    return []
  }
}

export function EventDetailPanel({ event, onClose, fallbackFocusRef }: EventDetailPanelProps) {
  const { formatTime } = useTimeFormat()
  const [copied, setCopied] = useState<string | null>(null)
  const openerRef = useRef<HTMLElement | null>(null)
  const closeRef = useRef<HTMLButtonElement>(null)

  if (!event) return null

  const copyToClipboard = async (text: string, field: string) => {
    if (!(await copyText(text))) {
      toast.error("Copy failed — clipboard unavailable", { subject: "copy" })

      return
    }

    setCopied(field)
    setTimeout(() => setCopied(null), 2000)
  }

  const externalId = event.external_event_id
  const ports = parsePorts(event.top_dst_ports_json)
  // null: the detector sent no source ports; "[]": it sent an empty list.
  const srcPorts = event.top_src_ports_json == null ? null : parsePorts(event.top_src_ports_json)

  return (
    // Modal at every width: the fixed panel overlays the list rather than reserving layout space.
    <Dialog open onOpenChange={(open) => { if (!open) onClose() }}>
      <DialogContent
        aria-describedby={undefined}
        showCloseButton={false}
        initialFocus={() => {
          openerRef.current = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null

          return closeRef.current
        }}
        finalFocus={() => {
          // Base UI otherwise descends into the region and focuses its search field.
          queueMicrotask(() => {
            const target = openerRef.current?.isConnected ? openerRef.current : fallbackFocusRef?.current
            target?.focus()
          })

          return false
        }}
        className="inset-y-0 right-0 left-auto block h-dvh max-h-none w-full max-w-lg translate-x-0 translate-y-0 overflow-visible rounded-none border-0 bg-transparent p-0 shadow-none data-open:animate-none data-closed:animate-none max-md:p-0"
      >
        <div className="h-full overflow-y-auto overscroll-contain bg-popover shadow-md ring-1 ring-foreground/10 duration-150 animate-in slide-in-from-right">
          <DialogTitle className="sr-only">Event details</DialogTitle>
          <div className="sticky top-0 z-10 flex items-center justify-between gap-3 border-b bg-popover px-4 py-3">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <Link
                href={`/ip-history?ip=${encodeURIComponent(event.victim_ip)}`}
                className="break-all rounded-sm font-mono text-base font-semibold hover:underline"
              >
                {event.victim_ip}
              </Link>
              <Tag>{event.vector.replaceAll("_", " ")}</Tag>
              <Tag>{event.source}</Tag>
            </div>
            <DialogClose render={
              <Button ref={closeRef} variant="ghost" size="icon" aria-label="Close panel">
                <X className="size-4" aria-hidden="true" />
              </Button>
            } />
          </div>

          <div className="space-y-4 p-4">
            <FieldList>
              <InfoItem
                label="Event ID"
                value={event.event_id}
                mono
                copyable
                copied={copied === "id"}
                onCopy={() => copyToClipboard(event.event_id, "id")}
              />
              {externalId && (
                <InfoItem
                  label="External ID"
                  value={externalId}
                  mono
                  copyable
                  copied={copied === "ext"}
                  onCopy={() => copyToClipboard(externalId, "ext")}
                />
              )}
              <Field label="Source">{event.source}</Field>
              <Field label="Vector">{event.vector.replaceAll("_", " ")}</Field>
              <Field label="Outcome" className="sm:col-span-2">
                <EventOutcomePill outcome={event.outcome} />
                <EventPortCoverage event={event} detail />
                {event.outcome_reason && <span className="mt-1 block break-words text-sm">{event.outcome_reason}</span>}
                {event.outcome_mitigation_ids?.map((id) => (
                  <Link key={id} href={`/mitigations/${id}`} className="mt-1 block break-all rounded-sm font-mono text-xs hover:underline">
                    {id}
                  </Link>
                ))}
              </Field>
              {event.attack && (
                <Field label="Attack" className="sm:col-span-2">
                  <AttackPill attack={event.attack} />
                  <span className="mt-1 block text-sm tabular-nums">
                    {event.attack.ended_at
                      ? `Ended ${formatTime(event.attack.ended_at)}`
                      : event.attack.rule_expires_at
                        ? `Next rule deadline ${formatTime(event.attack.rule_expires_at)}`
                        : "No live rule. Create a manual mitigation if the attack still needs one."}
                  </span>
                  {event.attack.rules_refused > 0 && <span className="block text-sm">Rules refused: {event.attack.rules_refused}</span>}
                </Field>
              )}
            </FieldList>

            <Card>
              <CardHeader>
                <CardTitle>Traffic</CardTitle>
              </CardHeader>
              <CardContent>
                <FieldList className="grid-cols-2">
                  <Field label="Bandwidth">
                    <span className="text-xl font-semibold tabular-nums">{formatBps(event.bps)}</span>
                    {event.bps ? <span className="block text-xs text-muted-foreground tabular-nums">{event.bps.toLocaleString("en-US")}&nbsp;bps</span> : null}
                  </Field>
                  <Field label="Packet rate">
                    <span className="text-xl font-semibold tabular-nums">{formatPps(event.pps)}</span>
                    {event.pps ? <span className="block text-xs text-muted-foreground tabular-nums">{event.pps.toLocaleString("en-US")}&nbsp;pps</span> : null}
                  </Field>
                </FieldList>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Attack details</CardTitle>
              </CardHeader>
              <CardContent>
                <FieldList className="grid-cols-2">
                  <Field label="Protocol">{protocolName(event.protocol)}</Field>
                  <Field label="Top destination ports">
                    <span className="font-mono">{ports.length > 0 ? ports.join(", ") : MISSING}</span>
                  </Field>
                  {srcPorts !== null && (
                    <Field label="Top source ports" className="col-span-2">
                      <span className="font-mono">{srcPorts.length > 0 ? srcPorts.join(", ") : "none reported"}</span>
                      <span className="block text-xs text-muted-foreground">In detector rank order. Playbook rules with src_ports: from_event keep only reflector-library ports.</span>
                    </Field>
                  )}
                </FieldList>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Confidence</CardTitle>
              </CardHeader>
              <CardContent>
                <ConfidenceBar value={event.confidence} />
                <p className="mt-2 text-xs text-muted-foreground text-pretty">
                  {isConfidence(event.confidence)
                    ? event.confidence >= 0.8
                      ? "High reported confidence."
                      : event.confidence >= 0.5
                        ? "Medium reported confidence."
                        : "Low reported confidence."
                    : "No valid confidence reported."}{" "}
                  Confidence alone does not confirm mitigation or router installation.
                </p>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Timeline</CardTitle>
              </CardHeader>
              <CardContent>
                <FieldList className="grid-cols-2">
                  <Field label="Event time"><span className="tabular-nums">{formatTime(event.event_timestamp)}</span></Field>
                  <Field label="Ingested">
                    <time dateTime={event.ingested_at} title={formatTime(event.ingested_at)} className="tabular-nums">{formatRelative(event.ingested_at)}</time>
                  </Field>
                </FieldList>
              </CardContent>
            </Card>

            <Button variant="outline" className="w-full" nativeButton={false} role="link" render={<Link href={`/mitigations?ip=${encodeURIComponent(event.victim_ip)}`} />}>
                <ExternalLink className="size-4" aria-hidden="true" />
                View mitigations for {event.victim_ip}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
}

function InfoItem({
  label,
  value,
  mono,
  copyable,
  copied,
  onCopy,
}: {
  label: string
  value: string
  mono?: boolean
  copyable?: boolean
  copied?: boolean
  onCopy?: () => void
}) {
  return (
    <Field label={label}>
      <span className="flex items-center gap-1">
        <span className={cn("truncate", mono && "font-mono")}>{value}</span>
        {copyable && onCopy && (
          <button
            type="button"
            onClick={onCopy}
            className="shrink-0 rounded-sm p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
            aria-label={`Copy ${label}`}
          >
            {copied ? <Check className="size-3 text-success" aria-hidden="true" /> : <Copy className="size-3" aria-hidden="true" />}
          </button>
        )}
      </span>
    </Field>
  )
}
