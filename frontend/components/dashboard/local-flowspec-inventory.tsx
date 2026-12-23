"use client"

import { useSpeakerRoutes } from "@/hooks/use-api"
import { apiErrorCode, type SpeakerRoutesResponse } from "@/lib/api"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { describeMatch } from "./flowspec-preview"
import { EmptyState, ErrorState, LoadingRows } from "./states"
import { Tag } from "./status-pill"

const OBSERVATION_LABELS: Record<SpeakerRoutesResponse["observation_scope"], string> = {
  retained_local_flow_spec_intent: "Retained local FlowSpec intent",
  accepted_local_flow_spec_rib: "Accepted local FlowSpec RIB",
  adapter_local_flow_spec: "Adapter-local FlowSpec",
}

export function LocalFlowSpecInventory() {
  const { data, error, isValidating, mutate } = useSpeakerRoutes()
  const unsupported = apiErrorCode(error) === "speaker_observation_unsupported"

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 border-b px-4 py-3">
        <p className="max-w-[72ch] text-pretty text-muted-foreground">
          Read directly from the speaker, also rules that prefixd does not know. Blackholes are left out.
          This does not prove that a router got a rule or applies it.
        </p>
        <Button variant="outline" size="sm" disabled={isValidating} onClick={() => { void mutate() }}>
          Refresh
        </Button>
      </div>
      {error ? (
        <ErrorState
          title={unsupported ? "This speaker cannot report its rules" : "The rules of the speaker could not be loaded"}
          detail={unsupported
            ? "What it holds is unknown."
            : "What the speaker holds is unknown. Rules may still be there."}
          onRetry={() => { void mutate() }}
        />
      ) : !data ? (
        <LoadingRows label="Loading the rules of the speaker" />
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2 text-xs">
            <Tag>{data.backend}</Tag>
            <span>{OBSERVATION_LABELS[data.observation_scope]}</span>
            <span className="text-muted-foreground tabular-nums">{data.routes.length} {data.routes.length === 1 ? "rule" : "rules"}</span>
          </div>
          {data.routes.length === 0 ? (
            <EmptyState title="The speaker holds no rules" description="It sent a complete, empty list. Blackholes are not part of it, and routers do not report what they apply." />
          ) : (
            <Table aria-label="Rules of the speaker">
              <TableHeader>
                <TableRow>
                  <TableHead>Destination</TableHead>
                  <TableHead>Routing scope</TableHead>
                  <TableHead>Match</TableHead>
                  <TableHead>Actions</TableHead>
                  <TableHead>Injection owner</TableHead>
                  <TableHead>Inspect</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.routes.map((rule) => (
                  <TableRow key={JSON.stringify(rule)}>
                    <TableCell className="font-mono">{rule.nlri.dst_prefix || "any"}</TableCell>
                    <TableCell className="max-w-72 whitespace-normal break-words font-mono text-xs">{rule.nlri.scope ? `VPN${rule.nlri.scope.family === "ipv4" ? "v4" : "v6"} · RD ${rule.nlri.scope.rd} · RT ${(rule.route_targets ?? []).join(", ")}` : "Global"}</TableCell>
                    <TableCell className="min-w-48 max-w-96 whitespace-normal break-words">
                      {describeMatch({ ...rule.nlri, action_type: rule.actions[0]?.action_type ?? "" })}
                    </TableCell>
                    <TableCell className="tabular-nums">
                      {rule.actions.length === 0 ? "No actions reported" : rule.actions.map((action, actionIndex) => (
                        <div key={actionIndex}>
                          {action.action_type}{action.action_type === "mark" ? ` DSCP ${action.dscp ?? "unavailable"}` : action.action_type === "police" ? ` ${action.rate_bps === undefined ? "rate unavailable" : `${action.rate_bps.toLocaleString("en-US")} bps`}` : ""}
                        </div>
                      ))}
                    </TableCell>
                    <TableCell className="max-w-64 break-all font-mono text-xs">{rule.owner || "No injection owner"}</TableCell>
                    <TableCell>
                      <details>
                        <summary className="cursor-pointer rounded-sm py-1.5 whitespace-nowrap text-xs focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">Full rule for {rule.nlri.dst_prefix || "any destination"}</summary>
                        <pre className="mt-2 max-w-md overflow-x-auto text-xs">{JSON.stringify(rule, null, 2)}</pre>
                      </details>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          <p className="border-t px-4 py-2 text-xs text-muted-foreground">
            Injection owner identifies the speaker injection only; it does not establish this controller&apos;s ownership or a lease deadline.
          </p>
        </>
      )}
    </div>
  )
}
