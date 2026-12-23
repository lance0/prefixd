"use client"

import { useState, useId } from "react"
import Link from "next/link"
import { useSWRConfig } from "swr"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { StatusPill, Tag, healthTone, operationsCauseText } from "@/components/dashboard/status-pill"
import { BgpSessionStatus } from "@/components/dashboard/bgp-session-status"
import { PeerStateRow, peerSessionRows } from "@/components/dashboard/peer-session-list"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { ConfirmRemoval } from "@/components/dashboard/confirm-removal"
import { ProtectionLossSamples, RELOAD_ALTERNATIVE, useProtectionLossConfirmation } from "@/components/dashboard/protection-loss-dialog"
import { useConfigSettings, useHealthDetail, useSafelist, useStats, usePops, useOperators } from "@/hooks/use-api"
import { addSafelist, removeSafelist, reloadConfig, reloadStatus, reloadStatusClass, createOperator, deleteOperator, changePassword, apiErrorCode, apiErrorMessage, type OperatorInfo, type ReloadStatus } from "@/lib/api"
import { usePermissions } from "@/hooks/use-permissions"
import { useAuth } from "@/hooks/use-auth"
import { useTabParam } from "@/hooks/use-tab-param"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import {
  AlertCircle,
  RefreshCw,
  Plus,
  Trash2,
  Key,
} from "lucide-react"
import { PageHeader } from "@/components/dashboard/page-header"
import { ApiTokensPanel } from "@/components/dashboard/api-tokens"
import { SsoAccountsPanel } from "@/components/dashboard/sso-accounts"
import { UpdateCheck } from "@/components/dashboard/update-check"
import { EmptyState, ErrorState, LoadingRows } from "@/components/dashboard/states"
import { MISSING, formatRelative } from "@/lib/format"
import { formatControllerBuild } from "@/lib/controller-build"
import { useTimeFormat } from "@/components/time-zone-provider"

function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  const mins = Math.floor((seconds % 3600) / 60)

  if (days > 0) return `${days}d ${hours}h`

  if (hours > 0) return `${hours}h ${mins}m`

  return `${mins}m`
}

function LoadingCard({ title }: { title: string }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <LoadingRows label={`Loading ${title.toLowerCase()}`} rows={2} />
    </Card>
  )
}

function ErrorCard({ title, error, onRetry }: { title: string; error: string; onRetry: () => void }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <ErrorState
        title={error}
        detail="This does not mean the service is down. Retrying automatically; retry now, or check that the controller is reachable."
        onRetry={onRetry}
      />
    </Card>
  )
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 text-sm">
      <dt className="text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
    </div>
  )
}


/** The configuration that the controller runs, without its secrets. Loaded when somebody opens it. */
function RunningSettings() {
  const { formatTime } = useTimeFormat()
  const contentId = useId()
  const [open, setOpen] = useState(false)

  return (
    <section aria-labelledby={`${contentId}-title`} className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id={`${contentId}-title`} className="text-sm font-semibold">Running settings</h2>
        <Button variant="outline" size="sm" aria-expanded={open} aria-controls={contentId} onClick={() => setOpen(!open)}>
          {open ? "Hide" : "Show"} running settings
        </Button>
      </div>
      <div id={contentId}>{open ? <SettingsText formatTime={formatTime} /> : null}</div>
    </section>
  )
}

function SettingsText({ formatTime }: { formatTime: (value: string) => string }) {
  const { data, error, mutate } = useConfigSettings()

  if (error) {
    return (
      <Card>
        <ErrorState
          title="Unable to load settings"
          detail={apiErrorMessage(error, "The controller keeps its running configuration; retry, or check that it is reachable.")}
          onRetry={() => { void mutate() }}
        />
      </Card>
    )
  }

  if (!data) return <Card><LoadingRows label="Loading settings" /></Card>

  return (
    <Card>
      <CardHeader className="flex flex-wrap items-center justify-between gap-2">
        <CardTitle className="font-mono">prefixd.yaml</CardTitle>
        <span className="text-xs text-muted-foreground tabular-nums">Loaded {formatTime(data.loaded_at)}</span>
      </CardHeader>
      <CardContent>
        <pre tabIndex={0} aria-label="Running settings" className="max-h-[600px] overflow-auto whitespace-pre-wrap rounded-md bg-muted/50 p-4 font-mono text-xs">
          {JSON.stringify(data.settings, null, 2)}
        </pre>
      </CardContent>
    </Card>
  )
}

const USER_HEADINGS = ["Username", "Role", "Created", "Created by", "Last login"] as const
const TABS_ALL = ["status", "safelist", "users", "tokens"] as const
const TABS_WITH_USERS = ["status", "safelist", "users"] as const
const TABS_BASE = ["status", "safelist"] as const

export default function AdminPage() {
  const id = useId()
  const { formatTime, timeZone } = useTimeFormat()
  const { mutate } = useSWRConfig()
  const { operator } = useAuth()
  const permissions = usePermissions()
  // Tokens need an Admin session; only `none` mode still lists operators without changes.
  const [activeTab, setActiveTab] = useTabParam(permissions.canManageIdentity ? TABS_ALL : permissions.canListOperators ? TABS_WITH_USERS : TABS_BASE)
  const { data: health, error: healthError, isLoading: healthLoading, isStale: healthStale, mutate: mutateHealth } = useHealthDetail()
  const { data: stats, error: statsError, isLoading: statsLoading, mutate: mutateStats } = useStats()
  const { data: safelist, error: safelistError, isLoading: safelistLoading, mutate: mutateSafelist } = useSafelist()
  const { data: pops, error: popsError, isLoading: popsLoading, mutate: mutatePops } = usePops()
  const { data: operators, error: operatorsError, isLoading: operatorsLoading, mutate: mutateOperators } = useOperators(permissions.canListOperators)
  const peerRows = health ? peerSessionRows(health) : []

  const [newPrefix, setNewPrefix] = useState("")
  const [newReason, setNewReason] = useState("")
  const [isAddingSafelist, setIsAddingSafelist] = useState(false)
  const [safelistError2, setSafelistError2] = useState<string | null>(null)

  const [safelistNotice, setSafelistNotice] = useState<{
    prefix: string
    withdrawn: string[]
    warning?: string
  } | null>(null)

  const [isReloading, setIsReloading] = useState(false)
  const [reloadResult, setReloadResult] = useState<ReloadStatus | null>(null)
  const safelistProtection = useProtectionLossConfirmation()
  const reloadProtection = useProtectionLossConfirmation()

  // User management state
  const [showCreateUser, setShowCreateUser] = useState(false)
  const [newUsername, setNewUsername] = useState("")
  const [newPassword, setNewPassword] = useState("")
  const [newRole, setNewRole] = useState<"admin" | "operator" | "viewer">("operator")
  const [isCreatingUser, setIsCreatingUser] = useState(false)
  const [userError, setUserError] = useState<string | null>(null)
  const [deleteUserError, setDeleteUserError] = useState<string | null>(null)

  // Change password state
  const [passwordTarget, setPasswordTarget] = useState<OperatorInfo | null>(null)
  const [newUserPassword, setNewUserPassword] = useState("")
  const [currentPassword, setCurrentPassword] = useState("")
  const [isChangingPassword, setIsChangingPassword] = useState(false)

  const handleAddSafelist = async () => {
    if (!newPrefix.trim()) return

    const prefix = newPrefix.trim()
    const reason = newReason.trim()
    setIsAddingSafelist(true)
    setSafelistError2(null)
    setSafelistNotice(null)

    try {
      await safelistProtection.run({
        action: (confirmProtectionLoss) => addSafelist(
          prefix,
          reason,
          confirmProtectionLoss !== undefined ? { confirmProtectionLoss } : undefined,
        ),
        confirmLabel: "Confirm add",
        onResult: async (result) => {
          // Show the answer before the list refresh, which can stall.
          setNewPrefix("")
          setNewReason("")
          setSafelistNotice({
            prefix,
            withdrawn: result.withdrawn_mitigation_ids,
            warning: result.withdrawal_error,
          })
          await mutateSafelist()
        },
        onError: (error) => {
          setSafelistError2(apiErrorMessage(error))
        },
      })
    } finally {
      setIsAddingSafelist(false)
    }
  }

  const handleRemoveSafelist = async (prefix: string) => {
    try {
      await removeSafelist(prefix)
      await mutateSafelist()
    } catch (error) {
      setSafelistError2(error instanceof Error ? apiErrorMessage(error) : "Failed to remove prefix")
    }
  }

  const handleReloadConfig = async () => {
    setIsReloading(true)
    setReloadResult(null)

    try {
      await reloadProtection.run({
        action: (confirmProtectionLoss) => reloadConfig(confirmProtectionLoss !== undefined ? { confirmProtectionLoss } : undefined),
        confirmLabel: "Confirm reload",
        alternative: RELOAD_ALTERNATIVE,
        onResult: (outcome) => {
          const result = reloadStatus(outcome)
          setReloadResult(result)
          // Refresh all data
          void mutate(() => true)

          // Keys waiting on a restart stay visible until the next reload.
          if (result.tone === "ok") setTimeout(() => setReloadResult(null), 3000)
        },
        onError: (error) => {
          setReloadResult(reloadStatus(error))
        },
      })
    } finally {
      setIsReloading(false)
    }
  }

  const handleCreateUser = async () => {
    if (!newUsername.trim() || !newPassword.trim()) return
    
    setIsCreatingUser(true)
    setUserError(null)
    
    try {
      await createOperator(newUsername.trim(), newPassword, newRole)
      await mutateOperators()
      setShowCreateUser(false)
      setNewUsername("")
      setNewPassword("")
      setNewRole("operator")
    } catch (error) {
      setUserError(error instanceof Error ? apiErrorMessage(error) : "Failed to create user")
    } finally {
      setIsCreatingUser(false)
    }
  }

  const handleDeleteUser = async (op: OperatorInfo) => {
    setDeleteUserError(null)

    try {
      await deleteOperator(op.operator_id)
    } catch (error) {
      setDeleteUserError(error instanceof Error && apiErrorCode(error) === "conflict_last_admin"
        ? `${op.username} is the last local Admin and cannot be deleted. SSO accounts do not count.`
        : `${op.username} could not be deleted. Try again.`)
    }

    await mutateOperators()
  }

  const handleChangePassword = async () => {
    if (!passwordTarget || !newUserPassword.trim()) return

    if (operator?.id === passwordTarget.operator_id && !currentPassword.trim()) return

    setIsChangingPassword(true)
    setUserError(null)

    try {
      await changePassword(
        passwordTarget.operator_id,
        newUserPassword,
        operator?.id === passwordTarget.operator_id ? currentPassword : undefined
      )
      setPasswordTarget(null)
      setNewUserPassword("")
      setCurrentPassword("")
    } catch (error) {
      setUserError(error instanceof Error ? apiErrorMessage(error) : "Failed to change password")
    } finally {
      setIsChangingPassword(false)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Administration"
        description="Controller health, the safelist, operator accounts and API tokens."
        actions={
          <>
            {reloadResult && (
              <div className="flex max-w-md min-w-0 flex-col items-end gap-1">
                <span role="status" className={reloadStatusClass[reloadResult.tone]}>
                  {reloadResult.text}
                </span>
                {reloadResult.protection ? <ProtectionLossSamples impact={reloadResult.protection} /> : null}
              </div>
            )}
            {permissions.canReloadConfig && (
              <Button variant="outline" size="sm" onClick={handleReloadConfig} disabled={isReloading || reloadProtection.busy}>
                <RefreshCw className={isReloading ? "size-4 animate-spin" : "size-4"} aria-hidden="true" />
                Reload configuration
              </Button>
            )}
          </>
        }
      />
      {safelistProtection.dialog}
      {reloadProtection.dialog}

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="status">Status</TabsTrigger>
          <TabsTrigger value="safelist">
            Safelist
            {safelist && safelist.length > 0 && (
              <Badge variant="secondary">{safelist.length}</Badge>
            )}
          </TabsTrigger>
          {permissions.canListOperators && (
            <TabsTrigger value="users">Users</TabsTrigger>
          )}
          {permissions.canManageIdentity && (
            <TabsTrigger value="tokens">API tokens</TabsTrigger>
          )}
        </TabsList>

        <TabsContent value="status" className="mt-4 space-y-6">
          <section aria-labelledby="system-status" className="space-y-3">
            <h2 id="system-status" className="text-sm font-semibold">System status</h2>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
              {healthLoading && !healthError ? (
                <LoadingCard title="Daemon status" />
              ) : healthError ? (
                <ErrorCard title="Daemon status" error="Unable to reach the controller" onRetry={() => { void mutateHealth() }} />
              ) : healthStale ? (
                <ErrorCard title="Daemon status" error="Health observation is stale" onRetry={() => { void mutateHealth() }} />
              ) : health ? (
                <Card>
                  <CardHeader>
                    <CardTitle>Daemon status</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <dl className="space-y-2">
                      <Row label="Status"><StatusPill tone={healthTone(health.status)}>{health.status}</StatusPill></Row>
                      <Row label="Version"><span className="font-mono">{health.version || MISSING}</span></Row>
                      <Row label="Build"><span className="font-mono">{formatControllerBuild(health.build)}</span></Row>
                      <Row label="POP"><span className="font-mono">{health.pop}</span></Row>
                      <Row label="Uptime"><span className="tabular-nums">{formatUptime(health.uptime_seconds)}</span></Row>
                      <Row label="Observing playbooks">
                        {health.observing_playbooks && health.observing_playbooks.length > 0 ? (
                          <ul aria-label="Observing playbooks" className="flex max-w-64 flex-wrap justify-end gap-1">
                            {health.observing_playbooks.map((name) => (
                              <li key={name} className="break-all font-mono text-xs">{name}</li>
                            ))}
                          </ul>
                        ) : (
                          <span className="text-muted-foreground">None</span>
                        )}
                      </Row>
                    </dl>
                    {health.version ? (
                      <UpdateCheck currentVersion={health.version} />
                    ) : (
                      <p className="mt-3 text-xs text-muted-foreground">Controller did not report a version. Cannot check for updates.</p>
                    )}
                  </CardContent>
                </Card>
              ) : null}

              {healthLoading && !healthError ? (
                <LoadingCard title="BGP peers" />
              ) : healthError ? (
                <ErrorCard title="BGP peers" error="Unable to reach the controller" onRetry={() => { void mutateHealth() }} />
              ) : healthStale ? (
                <ErrorCard title="BGP peers" error="Health observation is stale" onRetry={() => { void mutateHealth() }} />
              ) : health ? (
                <Card>
                  <CardHeader>
                    <CardTitle>BGP peers</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-2">
                    {health.speaker?.capabilities.rule_reader === false && (
                      <p className="text-sm text-muted-foreground">Rule observation is unsupported by this speaker</p>
                    )}
                    {health.gobgp.status === "unsupported" ? (
                      <p className="text-sm text-muted-foreground">BGP peer observation is unsupported by this speaker</p>
                    ) : health.gobgp.status !== "connected" ? (
                      <p className="text-sm text-destructive" role="alert">BGP peer observation failed{health.gobgp.error ? `: ${health.gobgp.error}` : ""}</p>
                    ) : peerRows.length > 0 ? (
                      <dl className="space-y-2">
                        {peerRows.map(({ key, ...row }) => (
                          <PeerStateRow key={key} {...row} />
                        ))}
                      </dl>
                    ) : (
                      <p className="text-sm text-muted-foreground">No BGP peers configured</p>
                    )}
                    {health.router_sessions?.status === "observed"
                      && Math.max(0, (health.router_sessions.configured ?? 0) - (health.router_sessions.disabled ?? 0)) > 0
                      && (health.router_sessions.established ?? 0) === 0 && (
                        <p role="status" className="text-sm text-destructive">No router session established</p>
                      )}
                  </CardContent>
                </Card>
              ) : null}

              {healthLoading && !healthError ? (
                <LoadingCard title="Operations incident" />
              ) : healthError ? (
                <ErrorCard title="Operations incident" error="Unable to reach the controller" onRetry={() => { void mutateHealth() }} />
              ) : healthStale ? (
                <ErrorCard title="Operations incident" error="Health observation is stale" onRetry={() => { void mutateHealth() }} />
              ) : health ? (
                <Card>
                  <CardHeader>
                    <CardTitle>Operations incident</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <dl className="space-y-2">
                      <Row label="Status">
                        <StatusPill tone={healthTone(health.operations?.status ?? "unavailable")}>
                          {health.operations?.status ?? "unavailable"}
                        </StatusPill>
                      </Row>
                      {health.operations?.incident && (
                        <>
                          <Row label="Incident"><span className="font-mono break-all">{health.operations.incident.incident_id}</span></Row>
                          <Row label="Causes"><span>{operationsCauseText(health.operations.incident.causes)}</span></Row>
                          <Row label="Opened"><span className="tabular-nums"><time dateTime={health.operations.incident.opened_at}>{formatTime(health.operations.incident.opened_at)}</time> ({formatRelative(health.operations.incident.opened_at)})</span></Row>
                          <Row label="Updated"><span className="tabular-nums"><time dateTime={health.operations.incident.updated_at}>{formatTime(health.operations.incident.updated_at)}</time> ({formatRelative(health.operations.incident.updated_at)})</span></Row>
                        </>
                      )}
                    </dl>
                  </CardContent>
                </Card>
              ) : null}

              {statsLoading && !statsError ? (
                <LoadingCard title="Current usage" />
              ) : statsError ? (
                <ErrorCard title="Current usage" error="Unable to load usage" onRetry={() => { void mutateStats() }} />
              ) : stats ? (
                <Card>
                  <CardHeader>
                    <CardTitle>Current usage</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <dl className="space-y-2">
                      <Row label="Active mitigations"><span className="tabular-nums">{stats.total_active}</span></Row>
                      <Row label="Total mitigations"><span className="tabular-nums">{stats.total_mitigations}</span></Row>
                      <Row label="Total events"><span className="tabular-nums">{stats.total_events}</span></Row>
                    </dl>
                  </CardContent>
                </Card>
              ) : null}
            </div>
            {/* The cards above already say when there is no health. */}
            {health && !healthError ? <BgpSessionStatus /> : null}
          </section>

          <section aria-labelledby="points-of-presence" className="space-y-3">
            <h2 id="points-of-presence" className="text-sm font-semibold">Points of presence</h2>
            {popsLoading && !popsError ? (
              <LoadingCard title="POPs" />
            ) : popsError ? (
              <ErrorCard title="POPs" error="Unable to load POPs" onRetry={() => { void mutatePops() }} />
            ) : pops && pops.length > 0 ? (
              <Card>
                <CardContent className="flex flex-wrap gap-2">
                  {pops.map((pop) => (
                    <span key={pop.pop} className="inline-flex items-center gap-2 rounded-sm border px-2 py-0.5 text-sm">
                      <span className="font-mono">{pop.pop}</span>
                      <span className="text-muted-foreground tabular-nums">{pop.active_mitigations} active</span>
                    </span>
                  ))}
                </CardContent>
              </Card>
            ) : (
              <Card>
                <EmptyState
                  title="No POPs reported"
                  description="A POP is listed once a mitigation has been recorded for it in this database."
                />
              </Card>
            )}
          </section>

          <RunningSettings />
        </TabsContent>

        {/* Safelist Tab */}
        <TabsContent value="safelist" className="mt-4">
          <Card>
            <CardHeader>
              <CardDescription className="text-pretty">
                Protected prefixes that will never be mitigated. Add infrastructure IPs, router loopbacks, and critical services.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {/* Add new entry */}
              <div className="flex gap-2 max-sm:flex-wrap">
                <Input
                  aria-label="Safelist prefix"
                  placeholder="Prefix (e.g., 10.0.0.1/32)"
                  value={newPrefix}
                  onChange={(e) => setNewPrefix(e.target.value)}
                  className="font-mono flex-1"
                />
                <Input
                  aria-label="Safelist reason (optional)"
                  placeholder="Reason (optional)"
                  value={newReason}
                  onChange={(e) => setNewReason(e.target.value)}
                  className="flex-1"
                />
                <Button
                  onClick={handleAddSafelist}
                  disabled={!newPrefix.trim() || isAddingSafelist || safelistProtection.busy}
                  size="sm"
                >
                  {isAddingSafelist ? (
                    <RefreshCw className="size-4 animate-spin" />
                  ) : (
                    <>
                      <Plus className="size-4 mr-1" />
                      Add
                    </>
                  )}
                </Button>
              </div>

              {safelistError2 && (
                <div className="flex items-center gap-2 text-destructive text-sm">
                  <AlertCircle className="size-4" />
                  {safelistError2}
                </div>
              )}

              {safelistNotice && (
                safelistNotice.warning ? (
                  <div role="alert" className="space-y-1.5 rounded-md border border-warning/50 bg-warning/10 p-3 text-sm text-warning">
                    <p className="font-medium">Safelist entry saved, but some covered rules may still be in place.</p>
                    <p className="break-words">{safelistNotice.warning}</p>
                    {safelistNotice.withdrawn.length > 0 && (
                      <p className="break-words">Withdrawn mitigations: <span className="font-mono">{safelistNotice.withdrawn.join(", ")}</span></p>
                    )}
                    <p>Covered host FlowSpec rules are not withdrawn.</p>
                    {/* No ip filter: it is a substring match on victim_ip and hides covering rules.
                        All statuses: withdrawal also covers legacy escalated rows, which the active filter hides. */}
                    <Link href="/mitigations?status=all" className="inline-flex font-medium underline underline-offset-2">
                      Review all mitigations
                    </Link>
                  </div>
                ) : (
                  <div role="status" className="space-y-1 rounded-md border border-success/50 bg-success/10 p-3 text-sm text-success">
                    <p>Added {safelistNotice.prefix} to safelist.</p>
                    {safelistNotice.withdrawn.length > 0 && (
                      <p className="break-words">Withdrawn mitigations: <span className="font-mono">{safelistNotice.withdrawn.join(", ")}</span></p>
                    )}
                    <p className="text-muted-foreground">Covered host FlowSpec rules are not withdrawn.</p>
                  </div>
                )
              )}

              {/* Safelist table */}
              {safelistLoading && !safelistError ? (
                <LoadingRows label="Loading safelist" rows={3} />
              ) : safelistError ? (
                <ErrorState title="Unable to load the safelist" detail="Safelist entries still apply; this view could not be refreshed. Retry before adding or removing prefixes." onRetry={() => { void mutateSafelist() }} />
              ) : safelist && safelist.length > 0 ? (
                <div className="relative overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-border">
                        <th className="h-9 px-2 text-left text-xs font-medium text-muted-foreground">Prefix</th>
                        <th className="h-9 px-2 text-left text-xs font-medium text-muted-foreground">Reason</th>
                        <th className="h-9 px-2 text-left text-xs font-medium text-muted-foreground">Added by</th>
                        <th className="h-9 px-2 text-left text-xs font-medium text-muted-foreground">Added ({timeZone})</th>
                        <th className="w-10"><span className="sr-only">Actions</span></th>
                      </tr>
                    </thead>
                    <tbody>
                      {safelist.map((entry) => (
                        <tr key={entry.prefix} className="border-b border-border/50 hover:bg-secondary/50">
                          <td className="py-2 px-2 font-mono text-foreground">{entry.prefix}</td>
                          <td className="py-2 px-2 text-muted-foreground truncate max-w-48">{entry.reason || MISSING}</td>
                          <td className="py-2 px-2 text-muted-foreground">{entry.added_by}</td>
                          <td className="py-2 px-2 text-muted-foreground text-xs tabular-nums">
                            <time dateTime={entry.added_at}>{formatTime(entry.added_at)}</time>
                          </td>
                          <td className="py-2 px-2">
                            <ConfirmRemoval
                              trigger={
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="size-8 p-0 text-muted-foreground hover:text-destructive"
                                  aria-label={`Remove ${entry.prefix} from safelist`}
                                >
                                  <Trash2 className="size-4" />
                                </Button>
                              }
                              title="Remove from safelist?"
                              action="Remove"
                              onConfirm={() => handleRemoveSafelist(entry.prefix)}
                            >
                              This will allow <span className="font-mono">{entry.prefix}</span> to be mitigated
                              if an attack is detected. This action cannot be undone.
                            </ConfirmRemoval>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="rounded-md border border-dashed">
                  <EmptyState
                    title="No safelist entries"
                    description="Every prefix can be mitigated. Add a prefix above to protect it from automated mitigation."
                  />
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Users Tab (admin only) */}
        {permissions.canListOperators && (
          <TabsContent value="users" className="mt-4 space-y-4">
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardDescription className="text-pretty">
                    {permissions.canManageIdentity
                      ? "Manage operator accounts and permissions."
                      : "Operator accounts. Creating or deleting an account and setting a password need a signed-in Admin session; without one, use prefixdctl operators on the controller host."}
                  </CardDescription>
                  {permissions.canManageIdentity && <Dialog open={showCreateUser} onOpenChange={(open, details) => isCreatingUser ? details.cancel() : setShowCreateUser(open)}>
                    <DialogTrigger render={
                      <Button size="sm">
                        <Plus className="size-4 mr-1" />
                        Add user
                      </Button>
                    } />
                    <DialogContent>
                      <DialogHeader>
                        <DialogTitle>Create operator</DialogTitle>
                        <DialogDescription>
                          Add a new operator account.
                        </DialogDescription>
                      </DialogHeader>
                      <div className="space-y-4 py-4">
                        <div className="space-y-2">
                          <label htmlFor={`${id}-username`} className="text-sm font-medium">Username</label>
                          <Input
                            id={`${id}-username`}
                            placeholder="username"
                            value={newUsername}
                            onChange={(e) => setNewUsername(e.target.value)}
                          />
                        </div>
                        <div className="space-y-2">
                          <label htmlFor={`${id}-password`} className="text-sm font-medium">Password</label>
                          <Input
                            id={`${id}-password`}
                            type="password"
                            placeholder="minimum 8 characters"
                            value={newPassword}
                            onChange={(e) => setNewPassword(e.target.value)}
                          />
                        </div>
                        <div className="space-y-2">
                          <label htmlFor={`${id}-role`} className="text-sm font-medium">Role</label>
                          <NativeSelect
                            id={`${id}-role`}
                            value={newRole}
                            onChange={(event) => {
                              const value = event.target.value

                              if (value === "viewer" || value === "operator" || value === "admin") setNewRole(value)
                            }}
                          >
                            <NativeSelectOption value="viewer">Viewer (read-only)</NativeSelectOption>
                            <NativeSelectOption value="operator">Operator (can withdraw)</NativeSelectOption>
                            <NativeSelectOption value="admin">Admin (full access)</NativeSelectOption>
                          </NativeSelect>
                        </div>
                        {userError && (
                          <div className="flex items-center gap-2 text-destructive text-sm">
                            <AlertCircle className="size-4" />
                            {userError}
                          </div>
                        )}
                      </div>
                      <DialogFooter>
                        <Button variant="outline" disabled={isCreatingUser} onClick={() => setShowCreateUser(false)}>
                          Cancel
                        </Button>
                        <Button
                          onClick={handleCreateUser}
                          disabled={!newUsername.trim() || newPassword.length < 8 || isCreatingUser}
                        >
                          {isCreatingUser ? (
                            <RefreshCw className="size-4 animate-spin" />
                          ) : (
                            "Create"
                          )}
                        </Button>
                      </DialogFooter>
                    </DialogContent>
                  </Dialog>}
                </div>
              </CardHeader>
              <CardContent className="space-y-4">
                {deleteUserError && (
                  <div role="alert" className="flex items-center gap-2 rounded-md bg-destructive/10 p-3 text-sm text-destructive">
                    <AlertCircle className="size-4 shrink-0" aria-hidden="true" />
                    {deleteUserError}
                  </div>
                )}
                {operatorsLoading && !operatorsError ? (
                  <LoadingRows label="Loading operators" rows={3} />
                ) : operatorsError ? (
                  <ErrorState title="Unable to load operators" detail="Accounts are unchanged; this view could not be refreshed. Retry to reload." onRetry={() => { void mutateOperators() }} />
                ) : operators && operators.length > 0 ? (
                  <div className="relative overflow-x-auto">
                    <table className="w-full text-sm" aria-label="Operator accounts">
                      <thead>
                        <tr className="border-b border-border">
                          {USER_HEADINGS.map((heading) => (
                            <th key={heading} scope="col" className="h-9 px-2 text-left text-xs font-medium text-muted-foreground">{heading}</th>
                          ))}
                          <th scope="col" className="w-20"><span className="sr-only">Actions</span></th>
                        </tr>
                      </thead>
                      <tbody>
                        {operators.map((op) => (
                          <tr key={op.operator_id} className="border-b border-border/50 hover:bg-secondary/50">
                            <th scope="row" className="py-2 px-2 text-left font-normal text-foreground">
                              {op.username}
                              {operator?.id === op.operator_id && (
                                <span className="ml-2 text-xs text-muted-foreground">(you)</span>
                              )}
                            </th>
                            <td className="py-2 px-2">
                              <Tag>{op.role}</Tag>
                            </td>
                            <td className="py-2 px-2 text-muted-foreground text-xs tabular-nums">
                              <time dateTime={op.created_at}>{formatTime(op.created_at)}</time>
                            </td>
                            <td className="break-all py-2 px-2 text-xs">
                              {op.created_by === null ? (
                                <span className="text-muted-foreground">Not recorded</span>
                              ) : (
                                <bdi className="font-mono">{op.created_by}</bdi>
                              )}
                            </td>
                            <td className="py-2 px-2 text-muted-foreground text-xs tabular-nums">
                              {op.last_login_at ? <time dateTime={op.last_login_at}>{formatTime(op.last_login_at)}</time> : MISSING}
                            </td>
                            <td className="py-2 px-2">
                              <div className="flex gap-1">
                                {permissions.canManageIdentity && <>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    className="size-8 p-0 text-muted-foreground hover:text-foreground"
                                    onClick={() => setPasswordTarget(op)}
                                    aria-label={`Change password for ${op.username}`}
                                  >
                                    <Key className="size-4" />
                                  </Button>
                                  {operator?.id !== op.operator_id && (
                                    <ConfirmRemoval
                                      trigger={
                                        <Button
                                          variant="ghost"
                                          size="sm"
                                          className="size-8 p-0 text-muted-foreground hover:text-destructive"
                                          aria-label={`Delete ${op.username}`}
                                        >
                                          <Trash2 className="size-4" />
                                        </Button>
                                      }
                                      title="Delete operator?"
                                      action="Delete"
                                      onConfirm={() => handleDeleteUser(op)}
                                    >
                                      This will permanently delete the operator <span className="font-medium">{op.username}</span>.
                                      This action cannot be undone.
                                    </ConfirmRemoval>
                                  )}
                                </>}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="rounded-md border border-dashed">
                    <EmptyState
                      title="No operators configured"
                      description="Create an operator account to give someone access to this dashboard."
                    />
                  </div>
                )}
              </CardContent>
            </Card>
            {permissions.canManageIdentity && <SsoAccountsPanel />}
          </TabsContent>
        )}

        {permissions.canManageIdentity && (
          <TabsContent value="tokens" className="mt-4">
            <ApiTokensPanel key={operator?.id} />
          </TabsContent>
        )}
      </Tabs>

      {/* Change Password Dialog (outside tabs - floating dialog) */}
      <Dialog open={!!passwordTarget} onOpenChange={(open, details) => { if (isChangingPassword) details.cancel(); else if (!open) setPasswordTarget(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Change password</DialogTitle>
            <DialogDescription>
              Set a new password for <span className="font-medium">{passwordTarget?.username}</span>.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-4">
            {operator?.id === passwordTarget?.operator_id && (
              <div className="space-y-2">
                <label htmlFor={`${id}-current-password`} className="text-sm font-medium">Current password</label>
                <Input
                  id={`${id}-current-password`}
                  type="password"
                  placeholder="enter your current password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                />
              </div>
            )}
            <div className="space-y-2">
              <label htmlFor={`${id}-new-password`} className="text-sm font-medium">New password</label>
              <Input
                id={`${id}-new-password`}
                type="password"
                placeholder="minimum 8 characters"
                value={newUserPassword}
                onChange={(e) => setNewUserPassword(e.target.value)}
              />
            </div>
            {userError && (
              <div className="flex items-center gap-2 text-destructive text-sm">
                <AlertCircle className="size-4" />
                {userError}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" disabled={isChangingPassword} onClick={() => setPasswordTarget(null)}>
              Cancel
            </Button>
            <Button
              onClick={handleChangePassword}
              disabled={
                newUserPassword.length < 8 ||
                isChangingPassword ||
                (operator?.id === passwordTarget?.operator_id && currentPassword.length === 0)
              }
            >
              {isChangingPassword ? (
                <RefreshCw className="size-4 animate-spin" />
              ) : (
                "Change password"
              )}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
