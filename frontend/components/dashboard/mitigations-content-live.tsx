"use client"

import { useEffect, useMemo, useRef, useState } from "react"
import Link from "next/link"
import { mitigationTargetHref } from "@/lib/destination"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { Ban, Eye, Search, ShieldPlus, Filter, RefreshCw, XCircle, Plus, Download, Trash2 } from "lucide-react"
import { Checkbox } from "@/components/ui/checkbox"
import { StatusBadge } from "@/components/dashboard/status-badge"
import { OriginTag } from "@/components/dashboard/status-pill"
import { DivertedIndicator, DiversionsUnknownNotice } from "@/components/dashboard/diverted-indicator"
import { WithdrawalPendingPill } from "@/components/dashboard/withdrawal-pending"
import { ActionBadge } from "@/components/dashboard/action-badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { useConfigInventory, useMitigations, usePops } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { getAllMitigations, formatRoutingScope, withdrawMitigation, requestOutcomeUnknown, withdrawalUnknownOutcomeMessage, bulkWithdrawMitigations, type Mitigation } from "@/lib/api"
import { cn } from "@/lib/utils"
import { downloadCsv } from "@/lib/csv"
import { BlackholeDialog } from "@/components/dashboard/blackhole-dialog"
import { WithdrawConfirmDialog } from "@/components/dashboard/withdraw-confirm-dialog"
import { FlowSpecRuleDialog } from "@/components/dashboard/flowspec-rule-dialog"
import { describeMatch } from "@/components/dashboard/flowspec-preview"
import { EmptyState, ErrorState, LoadingRows } from "@/components/dashboard/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { formatBps, formatRelative, formatTimeRemaining } from "@/lib/format"
import { useTimeFormat } from "@/components/time-zone-provider"
import { subscribeMitigateNow } from "@/lib/mitigate-now"

// Offer only statuses new admissions produce, plus withdrawing for rows whose
// durable withdrawal is still pending. Live rows are active and legacy escalated;
// a stored pending row renders its pill without live controls.
const STATUS_FILTERS = ["active", "expired", "withdrawn", "withdrawing"] as const

const PENDING_REASON_NOTE = "Cleanup may still be pending; a pending request retains its original recorded reason."

type BulkWithdrawOutcome =
  | { kind: "withdrawn" }
  | { kind: "inactive" }
  | { kind: "failed"; error: string }
  | { kind: "unknown" }

function bulkTargetLabel(mitigation: Mitigation): string {
  const target = mitigation.dst_prefix || mitigation.victim_ip

  return mitigation.src_prefix ? `${target} from ${mitigation.src_prefix}` : target
}

function bulkActionLabel(mitigation: Mitigation): string {
  if (mitigation.action_type === "police") {
    return mitigation.rate_bps == null ? "police" : `police ${formatBps(mitigation.rate_bps)}`
  }

  if (mitigation.action_type === "mark") return `mark DSCP ${mitigation.dscp ?? "unavailable"}`

  return mitigation.action_type
}

function bulkTargetChange(
  snapshot: Mitigation,
  live: Mitigation | undefined,
  now: number,
  formatTime: (value: string | number | Date, now?: number) => string,
): string | null {
  if (!live) return "Ended or no longer listed while this dialog was open."

  if (live.status !== "active" && live.status !== "escalated") {
    return `Ended while this dialog was open: status is now ${live.status}.`
  }

  const changes: string[] = []

  if (live.status !== snapshot.status) changes.push(`status is now ${live.status}`)
  const liveScope = formatRoutingScope(live.vpn_scope)

  if (liveScope !== formatRoutingScope(snapshot.vpn_scope)) changes.push(`scope is now ${liveScope}`)

  if (live.action_type !== snapshot.action_type || live.rate_bps !== snapshot.rate_bps || live.dscp !== snapshot.dscp) {
    const liveAction = bulkActionLabel(live)

    if (live.rate_bps != null && snapshot.rate_bps != null && liveAction === bulkActionLabel(snapshot)) {
      changes.push(`rate changed from ${snapshot.rate_bps.toLocaleString("en-US")} bps to ${live.rate_bps.toLocaleString("en-US")} bps`)
    } else {
      changes.push(`action is now ${liveAction}`)
    }
  }

  if (live.expires_at !== snapshot.expires_at) changes.push(`expiry is now ${formatTime(live.expires_at, now)}`)

  return changes.length > 0 ? `Changed while this dialog was open: ${changes.join("; ")}.` : null
}

// A countdown under this many minutes reads as a warning.
const EXPIRY_WARNING_MS = 5 * 60_000

function validSearch(value: string): boolean {
  return !value.includes("\0") && new TextEncoder().encode(value).length <= 256
}

interface MitigationsContentLiveProps {
  initialSearch?: string | null
}

export function MitigationsContentLive({ initialSearch }: MitigationsContentLiveProps = {}) {
  const { formatTime } = useTimeFormat()
  const router = useRouter()
  const pathname = usePathname()
  const searchParams = useSearchParams()
  const mitigateRequested = searchParams.get("mitigate") === "true"
  const [statusFilters, setStatusFilters] = useState<string[]>(initialSearch && validSearch(initialSearch) ? [] : ["active"])
  const [searchDraft, setSearchDraft] = useState(initialSearch ?? "")
  const [searchQuery, setSearchQuery] = useState(() => validSearch(initialSearch ?? "") ? initialSearch ?? "" : "")
  const [cursors, setCursors] = useState<(string | undefined)[]>([undefined])
  const [isExporting, setIsExporting] = useState(false)
  const [exportError, setExportError] = useState<string | null>(null)
  const exportInFlight = useRef(false)
  const [showFilters, setShowFilters] = useState(false)
  const [withdrawTarget, setWithdrawTarget] = useState<Mitigation | null>(null)
  const [withdrawError, setWithdrawError] = useState<string | null>(null)
  const withdrawTrigger = useRef<HTMLButtonElement | null>(null)
  const searchInput = useRef<HTMLInputElement | null>(null)
  const mitigateNowButton = useRef<HTMLButtonElement | null>(null)
  const [mitigateNowOpen, setMitigateNowOpen] = useState(mitigateRequested)
  const [blackholeOpen, setBlackholeOpen] = useState(false)
  const [ruleOpen, setRuleOpen] = useState(false)
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [bulkWithdrawOpen, setBulkWithdrawOpen] = useState(false)
  const [bulkWithdrawError, setBulkWithdrawError] = useState<string | null>(null)
  const [bulkSummary, setBulkSummary] = useState("")
  const pendingBulkSummary = useRef("")
  const [bulkTargets, setBulkTargets] = useState<Mitigation[]>([])
  const [bulkOutcomes, setBulkOutcomes] = useState<Map<string, BulkWithdrawOutcome>>(() => new Map())
  const bulkWithdrawTrigger = useRef<HTMLButtonElement | null>(null)
  const [customerFilter, setCustomerFilter] = useState<string | null>(null)
  const [popFilter, setPopFilter] = useState<string | null>(null)
  const permissions = usePermissions()
  const itemsPerPage = 20

  const filters = {
    status: statusFilters.length > 0 ? statusFilters : undefined,
    customer_id: customerFilter ?? undefined,
    pop: popFilter ?? undefined,
    q: searchQuery || undefined,
  }

  const { data: mitigationsResp, error, isLoading, mutate } = useMitigations({
    ...filters,
    limit: itemsPerPage,
    cursor: cursors.at(-1),
  })

  const { data: inventory, error: inventoryError } = useConfigInventory()
  const { data: popInventory, error: popsError } = usePops()
  const customers = [...new Set(inventory?.customers.map((customer) => customer.customer_id).filter(Boolean))].sort()
  const pops = [...new Set(popInventory?.map((pop) => pop.pop).filter((pop) => pop !== "" && pop !== "all"))].sort()
  const mitigations = mitigationsResp?.mitigations
  const currentPage = cursors.length
  const searchInvalid = !validSearch(searchDraft)

  const resetPage = () => {
    setCursors([undefined])
    setSelectedIds(new Set())
  }

  const toggleStatusFilter = (status: string) => {
    setStatusFilters((prev) => {
      if (status === "withdrawing") {
        return prev.length === 1 && prev[0] === "withdrawing" ? [] : ["withdrawing"]
      }

      const withoutWithdrawing = prev.filter((value) => value !== "withdrawing")

      return withoutWithdrawing.includes(status)
        ? withoutWithdrawing.filter((value) => value !== status)
        : [...withoutWithdrawing, status]
    })
    resetPage()
  }

  const handleExport = async () => {
    if (exportInFlight.current) return
    exportInFlight.current = true
    setIsExporting(true)
    setExportError(null)

    try {
      const matching = await getAllMitigations(filters)
      const headers = ["mitigation_id", "status", "victim_ip", "dst_prefix", "src_prefix", "vector", "action_type", "customer_id", "created_at", "expires_at", "routing_scope", "dscp"]

      const rows = matching.map((m) => [
        m.mitigation_id, m.status, m.victim_ip, m.dst_prefix, m.src_prefix ?? "", m.vector, m.action_type,
        m.customer_id ?? "", m.created_at, m.expires_at, formatRoutingScope(m.vpn_scope), m.dscp?.toString() ?? "",
      ])

      downloadCsv(`mitigations-${new Date().toISOString().slice(0, 10)}.csv`, headers, rows)
    } catch (error) {
      setExportError(error instanceof Error ? error.message : "Mitigation export failed")
    } finally {
      exportInFlight.current = false
      setIsExporting(false)
    }
  }

  const handleWithdraw = async (reason: string) => {
    if (!withdrawTarget) return false
    setWithdrawError(null)

    try {
      await withdrawMitigation(withdrawTarget.mitigation_id, reason)
      mutate()

      return true
    } catch (e) {
      const error = e instanceof Error ? e : new Error("Failed to withdraw")
      setWithdrawError(requestOutcomeUnknown(error) ? withdrawalUnknownOutcomeMessage(1) : error.message)

      return false
    }
  }

  const selectableIds = useMemo(() => {
    return new Set(
      (mitigations ?? [])
        .filter((m) => m.status === "active" || m.status === "escalated")
        .map((m) => m.mitigation_id)
    )
  }, [mitigations])

  const allSelected = selectableIds.size > 0 && selectedIds.size === selectableIds.size && [...selectableIds].every((id) => selectedIds.has(id))

  useEffect(() => {
    if (bulkWithdrawOpen || error || !mitigations) return
    setSelectedIds((previous) => {
      const retained = [...previous].filter((id) => selectableIds.has(id))

      return retained.length === previous.size ? previous : new Set(retained)
    })
  }, [bulkWithdrawOpen, error, mitigations, selectableIds])

  useEffect(() => subscribeMitigateNow(() => setMitigateNowOpen(true)), [])

  // Consume a deep link once, so Back doesn't reopen a dismissed form.
  useEffect(() => {
    if (!mitigateRequested) return

    setMitigateNowOpen(true)

    const remaining = new URLSearchParams(searchParams)
    remaining.delete("mitigate")
    const query = remaining.toString()
    router.replace(`${pathname}${query ? `?${query}` : ""}${window.location.hash}`, { scroll: false })
  }, [mitigateRequested, pathname, router, searchParams])

  const toggleSelectAll = () => {
    if (allSelected) {
      setSelectedIds(new Set())
    } else {
      setSelectedIds(new Set(selectableIds))
    }
  }

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev)

      if (next.has(id)) {
        next.delete(id)
      } else {
        next.add(id)
      }

      return next
    })
  }

  const handleBulkWithdraw = async (reason: string) => {
    if (bulkTargets.length === 0) return false
    setBulkWithdrawError(null)

    const idsToSend = bulkFailedIds.length > 0
      ? bulkFailedIds
      : bulkUnknownIds.length > 0
        ? bulkUnknownIds
        : bulkTargets.map((target) => target.mitigation_id)

    try {
      const result = await bulkWithdrawMitigations(idsToSend, reason)
      const resultById = new Map(result.results.map((item) => [item.mitigation_id, item]))
      const nextOutcomes = new Map(bulkOutcomes)

      for (const id of idsToSend) {
        const item = resultById.get(id)

        if (!item) {
          nextOutcomes.set(id, { kind: "unknown" })
        } else if (item.status === "withdrawn") {
          nextOutcomes.set(id, { kind: "withdrawn" })
        } else if (item.status === "error" && item.error === "not active") {
          nextOutcomes.set(id, { kind: "inactive" })
        } else {
          nextOutcomes.set(id, { kind: "failed", error: item.error || "Withdrawal failed" })
        }
      }

      setBulkOutcomes(nextOutcomes)
      const remaining = new Set<string>()
      const counts = { withdrawn: 0, inactive: 0, failed: 0, unknown: 0 }

      for (const [id, { kind }] of nextOutcomes) {
        counts[kind]++

        if (kind === "failed" || kind === "unknown") remaining.add(id)
      }

      setSelectedIds(remaining)
      mutate()

      const { withdrawn: completed, inactive, failed, unknown } = counts

      if (remaining.size === 0) {
        // Radix hides the page from screen readers until the dialog finishes closing.
        pendingBulkSummary.current = `${completed} completed locally${inactive ? `, ${inactive} no longer active` : ""}.`

        return true
      }

      if (unknown > 0 && failed > 0) {
        setBulkWithdrawError(`${completed} completed locally, ${failed} failed, and ${unknown} have an unknown outcome.`)
      } else if (unknown > 0) {
        setBulkWithdrawError(`The controller returned no result for ${unknown} target${unknown === 1 ? "" : "s"}; the outcome is unknown.`)
      } else {
        setBulkWithdrawError(`${completed} completed locally, ${failed} failed. Retry the failed mitigations.`)
      }

      return false
    } catch (e) {
      const error = e instanceof Error ? e : new Error("Bulk withdraw failed")

      if (requestOutcomeUnknown(error)) {
        const nextOutcomes = new Map(bulkOutcomes)

        for (const id of idsToSend) nextOutcomes.set(id, { kind: "unknown" })
        setBulkOutcomes(nextOutcomes)
        setBulkWithdrawError(withdrawalUnknownOutcomeMessage(idsToSend.length))
      } else {
        setBulkWithdrawError(error.message)
      }

      return false
    }
  }

  useEffect(() => {
    if (!bulkWithdrawOpen && !error && mitigations?.length === 0 && cursors.length > 1) {
      setCursors((previous) => previous.slice(0, -1))
      setSelectedIds(new Set())
    }
  }, [bulkWithdrawOpen, error, mitigations, cursors.length])

  const filtersActive = searchQuery !== "" || customerFilter !== null || popFilter !== null

  const clearFilters = () => {
    setSearchQuery("")
    setSearchDraft("")
    setCustomerFilter(null)
    setPopFilter(null)
    resetPage()
  }

  const now = Date.now()
  const liveById = mitigations ? new Map(mitigations.map((mitigation) => [mitigation.mitigation_id, mitigation])) : null
  const bulkFailedIds = bulkTargets.filter((target) => bulkOutcomes.get(target.mitigation_id)?.kind === "failed").map((target) => target.mitigation_id)
  const bulkUnknownIds = bulkTargets.filter((target) => bulkOutcomes.get(target.mitigation_id)?.kind === "unknown").map((target) => target.mitigation_id)

  const bulkOutcomeRows = bulkTargets.flatMap((target) => {
    const outcome = bulkOutcomes.get(target.mitigation_id)

    return outcome ? [{ target, outcome }] : []
  })

  const bulkSubmitLabel = bulkFailedIds.length > 0
    ? `Retry failed (${bulkFailedIds.length})`
    : bulkUnknownIds.length > 0
      ? `Retry unknown (${bulkUnknownIds.length})`
      : `Withdraw ${bulkTargets.length}`

  return (
    <div className="space-y-4">
      <p role="status" aria-label="Bulk withdrawal summary" className="text-sm text-muted-foreground empty:sr-only">{bulkSummary}</p>
      {permissions.canWithdraw && selectedIds.size > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-md border bg-card px-4 py-2 sm:gap-3">
          <span className="text-sm font-medium tabular-nums">
            {selectedIds.size} selected
          </span>
          <Button
            variant="destructive"
            size="sm"
            onClick={(event) => {
              bulkWithdrawTrigger.current = event.currentTarget

              const snapshot = [...selectedIds].flatMap((id) => {
                const mitigation = mitigations?.find((item) => item.mitigation_id === id)

                return mitigation ? [mitigation] : []
              })

              setBulkSummary("")
              setBulkTargets(snapshot)
              setBulkOutcomes(new Map())
              setBulkWithdrawError(null)
              setBulkWithdrawOpen(true)
            }}
          >
            <Trash2 className="size-4" aria-hidden="true" />
            Withdraw selected ({selectedIds.size})
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setSelectedIds(new Set())}
          >
            Clear
          </Button>
        </div>
      )}

      <section aria-label="Mitigations" className="overflow-hidden rounded-md border bg-card">
        <div className="flex items-center gap-2 border-b p-3">
          <div className="relative min-w-0 flex-1">
            <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <Input
              ref={searchInput}
              placeholder="Search IP, vector or ID…"
              aria-label="Search mitigations"
              value={searchDraft}
              onChange={(e) => {
                const value = e.target.value
                setSearchDraft(value)

                if (validSearch(value)) {
                  setSearchQuery(value)
                  resetPage()
                }
              }}
              aria-invalid={searchInvalid}
              aria-describedby="mitigation-search-help"
              className="h-9 pl-9 text-base sm:text-sm"
              spellCheck={false}
              autoComplete="off"
            />
          </div>
          {permissions.canWithdraw && (
            <Button
              ref={mitigateNowButton}
              size="sm"
              className="h-9 shrink-0"
              onClick={() => setMitigateNowOpen(true)}
              aria-label="Mitigate now"
            >
              <Plus className="size-4" aria-hidden="true" />
              <span className="hidden sm:inline">Mitigate now</span>
            </Button>
          )}
          {permissions.canWithdraw && (
            <Button
              variant="outline"
              size="sm"
              className="h-9 shrink-0"
              onClick={() => setRuleOpen(true)}
              aria-label="Create FlowSpec rule"
            >
              <ShieldPlus className="size-4" aria-hidden="true" />
              <span className="hidden sm:inline">Rule</span>
            </Button>
          )}
          {permissions.isAdmin && (
            <Button
              variant="outline"
              size="sm"
              className="h-9 shrink-0 text-destructive"
              onClick={() => setBlackholeOpen(true)}
              aria-label="Blackhole a host"
            >
              <Ban className="size-4" aria-hidden="true" />
              <span className="hidden sm:inline">Blackhole</span>
            </Button>
          )}
          <Button
            variant="outline"
            size="icon"
            className="size-9 shrink-0"
            onClick={handleExport}
            disabled={searchInvalid || !mitigations?.length || isExporting || Boolean(error)}
            aria-label="Export CSV"
            title="Export all matching mitigations; timestamps remain UTC"
            aria-busy={isExporting}
          >
            <Download className="size-4" aria-hidden="true" />
          </Button>
          <Button
            variant="outline"
            size="icon"
            className="size-9 shrink-0"
            onClick={() => mutate()}
            disabled={isLoading}
            aria-label="Refresh mitigations"
          >
            <RefreshCw className={cn("size-4", isLoading && "animate-spin")} aria-hidden="true" />
          </Button>
          <Button
            variant="outline"
            size="icon"
            className="size-9 shrink-0 lg:hidden"
            onClick={() => setShowFilters(!showFilters)}
            aria-label="Toggle filters"
            aria-expanded={showFilters}
          >
            <Filter className="size-4" aria-hidden="true" />
          </Button>
        </div>

        <p id="mitigation-search-help" role={searchInvalid ? "alert" : undefined} className={cn("border-b px-4 py-2 text-sm", searchInvalid ? "text-destructive" : "text-muted-foreground")}>
          {searchInvalid ? "Search must be at most 256 UTF-8 bytes without null characters. Showing results for the last valid search." : "Search IP, vector, customer or ID. Maximum 256 UTF-8 bytes."}
        </p>

        <div
          className={cn(
            "flex-wrap items-center gap-2 border-b p-3",
            showFilters ? "flex" : "hidden lg:flex"
          )}
        >
          <Select
            disabled={!inventory}
            value={customerFilter === null ? "all" : `customer:${customerFilter}`}
            onValueChange={(v) => { setCustomerFilter(v === "all" ? null : v.slice("customer:".length)); resetPage() }}
          >
            <SelectTrigger className="h-9 w-full sm:w-40" aria-label="Customer">
              <SelectValue placeholder="Customer" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All customers</SelectItem>
              {customers.map((c) => (
                <SelectItem key={c} value={`customer:${c}`}>{c}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select
            disabled={!popInventory}
            value={popFilter === null ? "all" : `pop:${popFilter}`}
            onValueChange={(v) => { setPopFilter(v === "all" ? null : v.slice("pop:".length)); resetPage() }}
          >
            <SelectTrigger className="h-9 w-full sm:w-32" aria-label="POP">
              <SelectValue placeholder="POP" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All POPs</SelectItem>
              {pops.map((p) => (
                <SelectItem key={p} value={`pop:${p}`}>{p}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <div role="group" aria-label="Status" className="flex flex-wrap items-center gap-1.5">
            {STATUS_FILTERS.map((status) => {
              const pressed = statusFilters.includes(status)

              return (
                <button
                  key={status}
                  type="button"
                  aria-pressed={pressed}
                  onClick={() => toggleStatusFilter(status)}
                  className={cn(
                    "min-h-9 rounded-md border px-3 text-sm capitalize",
                    pressed
                      ? "border-foreground/30 bg-secondary font-medium text-foreground"
                      : "border-transparent text-muted-foreground hover:border-border hover:text-foreground"
                  )}
                >
                  {status}
                </button>
              )
            })}
          </div>
        </div>

        {(inventoryError || popsError) && (
          <p className="border-b px-4 py-2 text-sm text-destructive">Some filter choices could not be loaded. Search still covers stored customer IDs.</p>
        )}
        {exportError && <p role="alert" className="border-b px-4 py-2 text-sm text-destructive">CSV export failed: {exportError}. No file was downloaded.</p>}
        <DiversionsUnknownNotice className="border-b px-4 py-2 text-sm text-warning" />
        {error ? (
          <ErrorState
            title="Unable to load mitigations"
            detail={`${error.message}. Rules may still be active; this list could not be refreshed.`}
            onRetry={() => { void mutate() }}
            retryLabel="Retry mitigations"
          />
        ) : isLoading && !mitigations ? (
          <LoadingRows label="Loading mitigations" rows={5} />
        ) : !mitigations?.length ? (
          filtersActive ? (
            <EmptyState
              title="No matching mitigations"
              description="Nothing matches this search or filter."
              action={<Button variant="outline" size="sm" onClick={clearFilters}>Clear search and filters</Button>}
            />
          ) : (
            <EmptyState
              title={statusFilters.length > 0 ? "No mitigations with these statuses" : "No mitigations yet"}
              description={statusFilters.length > 0 ? "Choose other statuses above, or review incoming events." : "Mitigation intent will appear here when a detector or operator requests it."}
              action={<Link href="/events" className="rounded-sm text-sm text-primary hover:underline">Review events</Link>}
            />
          )
        ) : (
          <>
            <Table>
              <TableHeader className="sr-only md:not-sr-only md:table-header-group">
                <TableRow className="hover:bg-transparent">
                  {permissions.canWithdraw && (
                    <TableHead className="w-10">
                      <Checkbox
                        checked={allSelected}
                        onCheckedChange={toggleSelectAll}
                        aria-label="Select all active mitigations on this page"
                        disabled={selectableIds.size === 0}
                      />
                    </TableHead>
                  )}
                  <TableHead>Target</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Vector</TableHead>
                  <TableHead>Match</TableHead>
                  <TableHead aria-sort="descending">Created</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead><span className="sr-only">Row actions</span></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {mitigations.map((mitigation) => {
                  const live = mitigation.status === "active" || mitigation.status === "escalated"
                  const remaining = Date.parse(mitigation.expires_at) - now
                  const vector = mitigation.vector.replace(/_/g, " ")
                  const match = describeMatch(mitigation)
                  const isSelectable = live

                  return (
                    <TableRow
                      key={mitigation.mitigation_id}
                      data-state={selectedIds.has(mitigation.mitigation_id) ? "selected" : undefined}
                      className="grid cursor-pointer grid-cols-[1fr_auto] gap-x-3 gap-y-2 px-3 py-3 md:table-row md:p-0"
                      onClick={() => router.push(`/mitigations/${mitigation.mitigation_id}`)}
                    >
                      {permissions.canWithdraw && (
                        <TableCell className="order-5 self-center p-0 md:p-2 md:px-3" onClick={(e) => e.stopPropagation()}>
                          {isSelectable ? (
                            <Checkbox
                              checked={selectedIds.has(mitigation.mitigation_id)}
                              onCheckedChange={() => toggleSelect(mitigation.mitigation_id)}
                              aria-label={`Select mitigation ${mitigation.victim_ip}`}
                            />
                          ) : null}
                        </TableCell>
                      )}
                      <TableCell className="order-1 min-w-0 p-0 md:px-3 md:py-2">
                        <Link
                          href={mitigationTargetHref(mitigation)}
                          onClick={(e) => e.stopPropagation()}
                          className="break-all rounded-sm font-mono font-medium hover:underline"
                        >
                          {mitigation.victim_ip}
                        </Link>
                        <span className="mt-0.5 block break-words font-mono text-xs text-muted-foreground">{formatRoutingScope(mitigation.vpn_scope)}</span>
                        <span className="mt-0.5 block text-xs text-muted-foreground md:hidden">
                          {vector} · {match} · created {formatRelative(mitigation.created_at, now)}
                        </span>
                      </TableCell>
                      <TableCell className="order-2 justify-self-end p-0 md:px-3 md:py-2">
                        <span className="flex flex-wrap items-center justify-end gap-1 md:justify-start">
                          <StatusBadge status={mitigation.status} />
                          <WithdrawalPendingPill pending={mitigation.withdrawal_pending} now={now} />
                          <OriginTag origin={mitigation.origin_mode} />
                          <DivertedIndicator host={mitigation.victim_ip} scope={mitigation.vpn_scope?.identity ?? null} pop={mitigation.pop} />
                        </span>
                      </TableCell>
                      <TableCell className="order-3 p-0 md:px-3 md:py-2">
                        <ActionBadge actionType={mitigation.action_type} rateBps={mitigation.rate_bps} dscp={mitigation.dscp} />
                      </TableCell>
                      <TableCell className="hidden text-muted-foreground md:table-cell">{vector}</TableCell>
                      <TableCell className="hidden max-w-56 whitespace-normal break-words text-muted-foreground md:table-cell">{match}</TableCell>
                      <TableCell className="hidden text-muted-foreground tabular-nums md:table-cell">
                        <time dateTime={mitigation.created_at} title={formatTime(mitigation.created_at, now)}>
                          {formatRelative(mitigation.created_at, now)}
                        </time>
                      </TableCell>
                      <TableCell className="order-4 justify-self-end p-0 text-right tabular-nums md:px-3 md:py-2 md:text-left">
                        <time
                          dateTime={mitigation.expires_at}
                          className={cn(live && remaining < EXPIRY_WARNING_MS ? "text-warning" : live ? "font-medium text-foreground" : "text-muted-foreground")}
                        >
                          {live ? <><span className="md:hidden">Expires in </span>{formatTimeRemaining(mitigation.expires_at, now)}</> : formatRelative(mitigation.expires_at, now)}
                        </time>
                        <span className="block whitespace-nowrap text-xs text-muted-foreground">{formatTime(mitigation.expires_at, now)}</span>
                      </TableCell>
                      <TableCell className="order-6 col-start-2 justify-self-end p-0 md:px-3 md:py-1">
                        <div className="flex items-center justify-end gap-1">
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="size-9 md:size-8"
                                onClick={(e) => {
                                  e.stopPropagation()
                                  router.push(`/mitigations/${mitigation.mitigation_id}`)
                                }}
                                aria-label="View mitigation details"
                              >
                                <Eye className="size-4" aria-hidden="true" />
                              </Button>
                            </TooltipTrigger>
                            <TooltipContent>View details</TooltipContent>
                          </Tooltip>
                          {permissions.canWithdraw && isSelectable && (
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="size-9 text-destructive hover:bg-destructive/10 hover:text-destructive md:size-8"
                                  onClick={(e) => {
                                    e.stopPropagation()
                                    withdrawTrigger.current = e.currentTarget
                                    setWithdrawError(null)
                                    setWithdrawTarget(mitigation)
                                  }}
                                  aria-label="Withdraw mitigation"
                                >
                                  <XCircle className="size-4" aria-hidden="true" />
                                </Button>
                              </TooltipTrigger>
                              <TooltipContent>Withdraw</TooltipContent>
                            </Tooltip>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </>
        )}
        {(currentPage > 1 || Boolean(mitigations?.length)) && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-3 text-sm text-muted-foreground">
            <span className="tabular-nums">
              {error ? "Page unavailable" : isLoading ? "Loading page…" : `${mitigations?.length ?? 0} on this page · Newest first`}
            </span>
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setCursors((previous) => previous.slice(0, -1))
                  setSelectedIds(new Set())
                }}
                disabled={currentPage === 1 || isLoading}
              >
                Previous
              </Button>
              <span className="tabular-nums">
                Page {currentPage}
              </span>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  const nextCursor = mitigationsResp?.next_cursor

                  if (nextCursor) {
                    setCursors((previous) => [...previous, nextCursor])
                    setSelectedIds(new Set())
                  }
                }}
                disabled={isLoading || Boolean(error) || !mitigationsResp?.has_more || !mitigationsResp.next_cursor}
              >
                Next
              </Button>
            </div>
          </div>
        )}
      </section>

      <WithdrawConfirmDialog
        open={!!withdrawTarget}
        onClose={() => {
          setWithdrawTarget(null)
          setWithdrawError(null)
        }}
        title="Withdraw mitigation"
        description={<>
          Request withdrawal for <span className="font-mono font-semibold">{withdrawTarget?.dst_prefix || withdrawTarget?.victim_ip}</span>
          {withdrawTarget?.vpn_scope ? <> in <span className="font-mono">{formatRoutingScope(withdrawTarget.vpn_scope)}</span></> : null}
          {withdrawTarget?.src_prefix ? <> from source <span className="font-mono">{withdrawTarget.src_prefix}</span></> : null}
          {" "}({withdrawTarget?.action_type}).
          Local completion is recorded in the audit log. Router convergence and traffic filtering are not verified here.
        </>}
        reasonPlaceholder="e.g., False positive, attack subsided"
        pendingStatus="Waiting for local withdrawal completion..."
        onConfirm={handleWithdraw}
        error={withdrawError}
        errorDetail={PENDING_REASON_NOTE}
        trigger={withdrawTrigger}
        fallback={searchInput}
      />

      <WithdrawConfirmDialog
        open={bulkWithdrawOpen}
        onClose={() => {
          setBulkWithdrawOpen(false)
          setBulkWithdrawError(null)
          setBulkTargets([])
          setBulkOutcomes(new Map())
        }}
        title="Withdraw selected mitigations"
        description={<>
          Request withdrawal of <span className="font-semibold">{bulkTargets.length}</span> FlowSpec
          {bulkTargets.length === 1 ? " rule" : " rules"}. Local completion is recorded in the audit log.
          Router convergence and traffic filtering are not verified here.
        </>}
        reasonPlaceholder="e.g., False positive wave, incident resolved"
        submitLabel={bulkSubmitLabel}
        pendingStatus="Waiting for local withdrawal completion..."
        onConfirm={handleBulkWithdraw}
        reasonReadOnly={bulkOutcomes.size > 0}
        onCompletedClose={() => setBulkSummary(pendingBulkSummary.current)}
        error={bulkWithdrawError}
        errorDetail={PENDING_REASON_NOTE}
        trigger={bulkWithdrawTrigger}
        fallback={searchInput}
      >
        <div className={bulkOutcomeRows.length > 0 ? "mt-3" : undefined} aria-live="polite" aria-atomic="true">
          {bulkOutcomeRows.length > 0 && (
            <>
              <p className="mb-1 text-sm font-medium">Withdrawal results</p>
              <ul aria-label="Withdrawal results" className="max-h-48 space-y-1.5 overflow-y-auto text-sm">
                {bulkOutcomeRows.map(({ target, outcome }) => (
                  <li key={target.mitigation_id} className="rounded-md border border-border bg-muted/30 px-2.5 py-2">
                    <span className="block break-all font-mono font-medium">{bulkTargetLabel(target)}</span>
                    <span className="block break-all font-mono text-xs text-muted-foreground">{target.mitigation_id}</span>
                    <span className="mt-1 block">
                      {outcome.kind === "withdrawn"
                        ? "Completed locally"
                        : outcome.kind === "inactive"
                          ? "No longer active"
                          : outcome.kind === "failed"
                            ? `Failed: ${outcome.error}`
                            : "Outcome unknown"}
                    </span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
        {bulkTargets.length > 0 && (
          <section className="mt-4">
            <div className="mb-1 flex items-center justify-between gap-2">
              <h3 className="text-sm font-medium">Selected mitigations</h3>
              <span className="text-xs tabular-nums text-muted-foreground">{bulkTargets.length} selected</span>
            </div>
            <ul
              aria-label="Selected mitigations"
              tabIndex={0}
              className="max-h-56 space-y-2 overflow-y-auto rounded-md border border-border bg-muted/20 p-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {bulkTargets.map((target) => {
                const live = liveById?.get(target.mitigation_id)
                const outcome = bulkOutcomes.get(target.mitigation_id)

                const settled = outcome?.kind === "withdrawn" || outcome?.kind === "inactive"
                const change = liveById && !settled ? bulkTargetChange(target, live, now, formatTime) : null

                return (
                  <li
                    key={target.mitigation_id}
                    data-mitigation-id={target.mitigation_id}
                    className="rounded-md border border-border bg-background/80 p-2.5 text-sm"
                  >
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                      <div className="min-w-0">
                        <p className="break-all font-mono font-medium">{bulkTargetLabel(target)}</p>
                        <p className="mt-0.5 break-words text-xs text-muted-foreground">
                          Scope: {formatRoutingScope(target.vpn_scope)}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 sm:justify-end">
                        <span className="text-xs text-muted-foreground">Action</span>
                        <ActionBadge actionType={target.action_type} rateBps={target.rate_bps} dscp={target.dscp} />
                        <span className="text-xs tabular-nums text-muted-foreground">
                          Expires {formatTimeRemaining(target.expires_at, now)}
                        </span>
                      </div>
                    </div>
                    <p className="mt-1 text-xs tabular-nums text-muted-foreground">
                      <time dateTime={target.expires_at}>{formatTime(target.expires_at, now)}</time>
                    </p>
                    {change && (
                      <p role="status" className="mt-1.5 text-xs text-warning">{change}</p>
                    )}
                  </li>
                )
              })}
            </ul>
          </section>
        )}
      </WithdrawConfirmDialog>

      {permissions.canWithdraw && <FlowSpecRuleDialog open={mitigateNowOpen} onOpenChange={setMitigateNowOpen} canSourceOnly={permissions.isAdmin} fromPlaybook fallbackFocus={mitigateNowButton} />}
      {permissions.canWithdraw && <FlowSpecRuleDialog open={ruleOpen} onOpenChange={setRuleOpen} canSourceOnly={permissions.isAdmin} />}
      {permissions.isAdmin && <BlackholeDialog open={blackholeOpen} onOpenChange={setBlackholeOpen} />}
    </div>
  )
}
