"use client"

import { useId, useRef, useState, type FormEvent } from "react"
import { Copy, RefreshCw } from "lucide-react"
import { toast } from "@/components/ui/toast"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { useTimeFormat } from "@/components/time-zone-provider"
import { ApiError, apiErrorMessage, createApiToken, isText, revokeApiToken, rotateApiToken, type ApiToken, type TokenScope } from "@/lib/api"
import { copyText } from "@/lib/clipboard"
import { SOURCE_PATTERN } from "@/lib/detector-sources"
import { MISSING } from "@/lib/format"
import { replacementName, tokenSnippets } from "@/lib/tokens"

const NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,57}$/
const EXPIRY_DAYS = ["never", "30", "90", "365"] as const

// Per-viewer convenience: only the controller URL is stored, never anything about a token.
const API_BASE_KEY = "prefixd-token-snippet-api"

function initialApiBase(): string {
  if (typeof window === "undefined") return ""

  try {
    return window.localStorage.getItem(API_BASE_KEY) || window.location.origin
  } catch {
    return window.location.origin
  }
}

async function copy(text: string, what: string): Promise<boolean> {
  const copied = await copyText(text)

  if (copied) toast.success(`${what} copied`, { subject: "copy" })
  else toast.error("Copy failed: clipboard unavailable. Select the text and copy it instead.", { subject: "copy" })

  return copied
}

interface CreatedSecret {
  name: string
  scope: TokenScope
  source: string | null
  token: string
}

interface UnresolvedAttempt {
  name: string
  conflict: boolean
}

/** A coded refusal before any write from this request; an unknown outcome is not one. */
function isDefiniteRefusal(error: Error): error is ApiError {
  return error instanceof ApiError && (
    (error.status >= 400 && error.status < 500)
    || error.code === "standby"
    || error.code === "fence_lost"
    || error.code === "shutting_down"
  )
}

interface IssueTokenDialogProps {
  /** The token to replace, or null for a new one. */
  original: ApiToken | null
  tokens: ApiToken[]
  now: number
  onClose: () => void
  restoreFocus: () => HTMLElement | null
  sources: string[]
  bearerAdapters: string[]
  refresh: () => void
}

/** Creates a token or its replacement, and shows the secret once (ADR 034 §9). */
export function IssueTokenDialog({ original, tokens, now, onClose, restoreFocus, sources, bearerAdapters, refresh }: IssueTokenDialogProps) {
  const id = useId()
  const { formatTime } = useTimeFormat()
  const current = original && tokens.find((token) => token.token_id === original.token_id)
  const unavailable = original && (!current || current.revoked_at !== null)
  const expired = original?.expires_at && Date.parse(original.expires_at) <= now
  const [name, setName] = useState(() => original ? replacementName(original.name, tokens) : "")
  const [scope, setScope] = useState<TokenScope>("ingest")
  const [source, setSource] = useState("")
  const [pop, setPop] = useState("")
  const [expiry, setExpiry] = useState<(typeof EXPIRY_DAYS)[number] | "">(original?.expires_at ? "" : "never")
  const [confirmedNever, setConfirmedNever] = useState(false)
  const needsConfirmation = original?.expires_at && expiry === "never"
  const [uncertain, setUncertain] = useState<{ name: string; expires_at: string | null } | null>(null)
  const [unresolved, setUnresolved] = useState<UnresolvedAttempt[]>([])
  const [collision, setCollision] = useState(false)
  const form = useRef<HTMLFormElement>(null)
  const pending = useRef(false)
  const [submitted, setSubmitted] = useState(false)
  const [isCreating, setIsCreating] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // The secret lives only here, and only until the dialog closes (ADR 034 §9).
  const [created, setCreated] = useState<CreatedSecret | null>(null)
  const [copied, setCopied] = useState(false)
  const [confirmDiscard, setConfirmDiscard] = useState(false)
  const [apiBase, setApiBase] = useState(initialApiBase)

  const nameError = !NAME_PATTERN.test(name) ? "Lowercase letters, digits and hyphens, starting with a letter or digit; at most 58 characters." : null
  const sourceError = !original && scope === "ingest" && !SOURCE_PATTERN.test(source) ? "An ingest token needs a source: lowercase letters, digits, hyphens and underscores." : null
  const popError = pop !== "" && !/^[!-~]{1,64}$/.test(pop) ? "1 to 64 printable characters without spaces." : null

  const requestClose = () => {
    if (pending.current) return

    // Closing before the secret is copied loses it for good: ask once.
    if (created && !copied && !confirmDiscard) {
      setConfirmDiscard(true)

      return
    }

    onClose()
  }

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()
    setSubmitted(true)

    if (pending.current || collision || unavailable || nameError || sourceError || popError || !expiry || (needsConfirmation && !confirmedNever)) return
    pending.current = true
    setIsCreating(true)
    setError(null)

    // Freeze the absolute deadline as well as the name across an ambiguous reply.
    const request = uncertain ?? {
      name,
      expires_at: expiry === "never" ? null : new Date(Date.now() + Number(expiry) * 86_400_000).toISOString(),
    }

    try {
      const response = original ? await rotateApiToken(original.name, request) : await createApiToken({
        name,
        scope,
        ...(scope === "ingest" && { source }),
        ...(pop && { pop }),
        ...(request.expires_at && { expires_at: request.expires_at }),
      })

      // Losing the tab, role or identity unmounts this form. Never pass a late receipt to another dialog.
      if (!form.current) return

      if (response?.name !== name || !isText(response.token) || !/^prefixd_[A-Za-z0-9_-]{43}$/.test(response.token)
        || (original && (response.scope !== original.scope || response.source !== original.source || response.pop !== original.pop))) {
        throw new Error("Missing or inconsistent token receipt")
      }

      setCreated({ name, scope: response.scope, source: response.source, token: response.token })
      setUncertain(null)
      refresh()
    } catch (error_) {
      if (!form.current) return
      const failure = error_ instanceof Error ? error_ : new Error("Failed to update the token")

      if (!original) {
        if (isDefiniteRefusal(failure)) {
          setError(apiErrorMessage(failure))

          return
        }

        // The same name again is refused if the token was stored, so only another name brings a secret.
        setUnresolved((attempts) => [...attempts, { name, conflict: false }])
        setCollision(true)
        refresh()

        return
      }

      const prior = uncertain

      if (isDefiniteRefusal(failure)) {
        const conflict = failure.status === 409

        if (prior) {
          setUncertain(null)
          setUnresolved((attempts) => [...attempts, { name: prior.name, conflict }])
        }

        if (conflict) {
          setCollision(true)
          setError(prior ? null : "This name is already used. Check the creator and rotation audit before choosing another name. Never revoke an unrelated token.")
        } else {
          setError(apiErrorMessage(failure))
        }
      } else {
        setUncertain(request)
      }

      refresh()
    } finally {
      pending.current = false
      setIsCreating(false)
    }
  }

  const changeApiBase = (value: string) => {
    setApiBase(value)

    try {
      window.localStorage.setItem(API_BASE_KEY, value)
    } catch {
      // Storage unavailable: the field still drives this dialog's snippets.
    }
  }

  const snippets = created ? tokenSnippets(created, apiBase.trim().replace(/\/+$/, ""), bearerAdapters) : []

  const unresolvedNotes = unresolved.length > 0 ? (
    <div role="alert" className="space-y-1 rounded-lg border border-warning/40 bg-warning/10 p-3 [overflow-wrap:anywhere]">
      {unresolved.map((attempt, index) => (
        <p key={`${attempt.name}-${index}`}>
          {!original ? (
            <>
              The outcome for <strong>{attempt.name}</strong> is unknown: the token may exist and work, but its secret is lost.
              Look for <strong>{attempt.name}</strong> in the token list, and revoke it if it is there and yours. It can still appear a little later.
              Take another name for the new token.
            </>
          ) : attempt.conflict ? (
            <>
              The earlier request for <strong>{attempt.name}</strong> probably succeeded: its name is already used and its secret is lost.
              Confirm the token&apos;s creator and rotation audit, then revoke it if it is yours before issuing under a new name.
            </>
          ) : (
            <>
              The outcome of the earlier request for <strong>{attempt.name}</strong> is still unknown until it is checked.
              Check the token list, creator and rotation audit.
            </>
          )}
        </p>
      ))}
    </div>
  ) : null

  return (
    <Dialog open onOpenChange={(next, details) => {
      if (pending.current || created) return details.cancel()

      if (!next) requestClose()
    }}>
      <DialogContent className="max-w-2xl" showCloseButton={!created} finalFocus={restoreFocus}>
        {created ? (
          // min-w-0 lets the snippets scroll inside the dialog instead of widening it.
          <div className="grid min-w-0 gap-4 [&>*]:min-w-0">
            <DialogHeader>
              <DialogTitle className="break-all pr-8">Token {created.name} created</DialogTitle>
              <DialogDescription className="text-pretty">
                Copy the token now. It is shown only once: prefixd stores only its hash, and closing this dialog clears it.
              </DialogDescription>
            </DialogHeader>
            {unresolvedNotes}
            {original && (
              <p className="rounded-md border bg-muted/40 p-3 text-sm [overflow-wrap:anywhere]">
                Install the new token on every client, reload each one and confirm delivery.
                Then revoke <strong>{original.name}</strong> separately. Rotation did not revoke it or extend its expiry.
              </p>
            )}
            <div className="space-y-1.5">
              <Label htmlFor={`${id}-secret`}>Token</Label>
              <div className="flex gap-2">
                <Input id={`${id}-secret`} readOnly value={created.token} className="font-mono text-[0.8125rem]" spellCheck={false} autoComplete="off" onFocus={(event) => event.currentTarget.select()} />
                <Button type="button" className="shrink-0" autoFocus onClick={async () => {
                  if (await copy(created.token, "Token")) {
                    setCopied(true)
                    setConfirmDiscard(false)
                  }
                }}>
                  <Copy className="size-4" aria-hidden="true" />
                  Copy token
                </Button>
              </div>
            </div>
            <section aria-labelledby={`${id}-snippets`} className="space-y-3">
              <h3 id={`${id}-snippets`} className="font-medium">Set up the client</h3>
              <div className="space-y-1.5">
                <Label htmlFor={`${id}-api`}>Controller API URL</Label>
                <Input id={`${id}-api`} type="url" value={apiBase} onChange={(event) => changeApiBase(event.target.value)} className="font-mono text-[0.8125rem]"
                  spellCheck={false} autoComplete="off" aria-describedby={`${id}-api-help`} />
                <p id={`${id}-api-help`} className="text-xs text-muted-foreground">
                  Must reach the controller API (the nginx ingress, or the controller on port 8080), not the dashboard alone.
                </p>
              </div>
              {snippets.map((snippet) => (
                <div key={snippet.title} className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-medium">{snippet.title}</p>
                    <Button type="button" variant="ghost" size="sm" className="h-7" onClick={() => { void copy(snippet.text, snippet.title) }} aria-label={`Copy ${snippet.title}`}>
                      <Copy className="size-3.5" aria-hidden="true" />
                    </Button>
                  </div>
                  <pre className="whitespace-pre-wrap break-all rounded-md border bg-muted/40 p-2 font-mono text-xs">{snippet.text}</pre>
                </div>
              ))}
            </section>
            {confirmDiscard && (
              <div role="alert" className="space-y-2 rounded-lg border border-warning/40 bg-warning/10 p-3">
                <p>The token has not been copied. Once this dialog closes it cannot be shown again; you would have to create another token.</p>
                <div className="flex flex-wrap gap-2">
                  <Button autoFocus type="button" size="sm" variant="outline" onClick={() => setConfirmDiscard(false)}>Keep it open</Button>
                  <Button type="button" size="sm" variant="destructive" onClick={onClose}>Close without copying</Button>
                </div>
              </div>
            )}
            <DialogFooter>
              <Button type="button" onClick={requestClose}>Done</Button>
            </DialogFooter>
          </div>
        ) : (
          <form ref={form} onSubmit={handleSubmit} noValidate className="grid min-w-0 gap-4 [&>*]:min-w-0">
            {original ? (
              <>
                <DialogHeader>
                  <DialogTitle className="pr-8 [overflow-wrap:anywhere]">Rotate {original.name}</DialogTitle>
                  <DialogDescription className="text-pretty">
                    {expired ? "Recovery only: this token has expired. There is no overlap." : "The original keeps working until it expires or you revoke it."}
                    {" "}The replacement keeps these bindings.
                  </DialogDescription>
                </DialogHeader>
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-lg border bg-muted/40 p-3 [overflow-wrap:anywhere] [&>dt]:text-muted-foreground">
                  <dt>Scope</dt><dd>{original.scope}</dd>
                  <dt>Source</dt><dd>{original.source ?? MISSING}</dd>
                  <dt>POP</dt><dd>{original.pop ?? "any POP"}</dd>
                  <dt>Expires</dt><dd>{original.expires_at ? formatTime(original.expires_at, now) : "never"}</dd>
                  <dt>Last used</dt><dd>{current?.last_used_at ? formatTime(current.last_used_at, now) : "not recorded"}</dd>
                </dl>
              </>
            ) : <DialogHeader>
              <DialogTitle>Create API token</DialogTitle>
              <DialogDescription className="text-pretty">
                Use one token per detector or automation, so each can be revoked on its own and audited as{" "}
                <span className="font-mono">token:&lt;name&gt;</span>.
              </DialogDescription>
            </DialogHeader>}
            {unresolvedNotes}
            <div className="space-y-1.5">
              <Label htmlFor={`${id}-name`}>{original ? "Replacement name" : "Name"}</Label>
              <Input id={`${id}-name`} value={name} disabled={isCreating || !!uncertain} onChange={(event) => {
                setName(event.target.value)
                setCollision(false)
                setError(null)
              }} placeholder="fnm-pop1" className="font-mono text-[0.8125rem]" spellCheck={false} autoComplete="off"
                aria-invalid={submitted && Boolean(nameError)} aria-describedby={`${id}-name-help`} />
              <p id={`${id}-name-help`} className={submitted && nameError ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>
                {submitted && nameError ? nameError : "Unique forever: a revoked name is never reused."}
              </p>
            </div>
            {!original && <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor={`${id}-scope`}>Scope</Label>
                <NativeSelect
                  id={`${id}-scope`}
                  value={scope}
                  onChange={(event) => {
                    const value = event.target.value

                    if (value === "ingest" || value === "operator" || value === "admin") setScope(value)
                  }}
                >
                  <NativeSelectOption value="ingest">ingest (a detector)</NativeSelectOption>
                  <NativeSelectOption value="operator">operator</NativeSelectOption>
                  <NativeSelectOption value="admin">admin</NativeSelectOption>
                </NativeSelect>
              </div>
              {scope === "ingest" && (
                <div className="space-y-1.5">
                  <Label htmlFor={`${id}-source`}>Source</Label>
                  <Input id={`${id}-source`} list={`${id}-sources`} value={source} onChange={(event) => setSource(event.target.value)} placeholder="fastnetmon" className="font-mono text-[0.8125rem]" spellCheck={false} autoComplete="off"
                    aria-invalid={submitted && Boolean(sourceError)} aria-describedby={`${id}-source-help`} />
                  <datalist id={`${id}-sources`}>
                    {sources.map((candidate) => <option key={candidate} value={candidate} />)}
                  </datalist>
                  <p id={`${id}-source-help`} className={submitted && sourceError ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>
                    {submitted && sourceError ? sourceError : "The only source this token can post as."}
                  </p>
                </div>
              )}
            </div>}
            {!original && scope !== "ingest" && (
              <p className="text-xs text-muted-foreground">
                {scope === "admin" ? "An admin token reaches every Admin route except tokens, operator accounts and passwords." : "An operator token reaches what the Operator role reaches, except the ingest routes."}
              </p>
            )}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {!original && <div className="space-y-1.5">
                <Label htmlFor={`${id}-pop`}>POP (optional)</Label>
                <Input id={`${id}-pop`} value={pop} onChange={(event) => setPop(event.target.value)} placeholder="any POP" className="font-mono text-[0.8125rem]" spellCheck={false} autoComplete="off"
                  aria-invalid={submitted && Boolean(popError)} aria-describedby={`${id}-pop-help`} />
                <p id={`${id}-pop-help`} className={submitted && popError ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>
                  {submitted && popError ? popError : "Accepted only by controllers with this POP. Empty means every POP on this database."}
                </p>
              </div>}
              <div className="space-y-1.5">
                <Label htmlFor={`${id}-expiry`}>{original ? "Replacement expiry" : "Expiry"}</Label>
                <NativeSelect
                  id={`${id}-expiry`}
                  disabled={isCreating || !!uncertain}
                  value={expiry}
                  aria-describedby={`${id}-expiry-help`}
                  onChange={(event) => {
                    const match = EXPIRY_DAYS.find((days) => days === event.target.value)

                    if (match) setExpiry(match)
                    setConfirmedNever(false)
                  }}
                >
                  <NativeSelectOption value="" disabled>Choose an expiry</NativeSelectOption>
                  <NativeSelectOption value="never">Never</NativeSelectOption>
                  <NativeSelectOption value="30">30 days</NativeSelectOption>
                  <NativeSelectOption value="90">90 days</NativeSelectOption>
                  <NativeSelectOption value="365">365 days</NativeSelectOption>
                </NativeSelect>
                <p id={`${id}-expiry-help`} className="text-xs text-muted-foreground">
                  {(original?.scope ?? scope) === "ingest" ? "After expiry, the detector cannot deliver events with this token." : "After expiry, clients must use a different token."}
                </p>
              </div>
            </div>
            {needsConfirmation && (
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={confirmedNever} disabled={isCreating || !!uncertain} onChange={(event) => setConfirmedNever(event.target.checked)} />
                I understand the replacement will never expire.
              </label>
            )}
            {uncertain && (
              <p role="alert" className="rounded-lg border border-warning/40 bg-warning/10 p-3 [overflow-wrap:anywhere]">
                Outcome unknown for <strong>{uncertain.name}</strong>. Check the token list, creator and rotation audit.
                An absent token may still be in flight. Retry only the identical request. If the secret was lost,
                revoke only the confirmed replacement before issuing under a fresh name.
              </p>
            )}
            {unavailable && <p role="alert" className="text-sm text-destructive">The original is revoked or no longer listed. Rotation is unavailable.</p>}
            {error && <p role="alert" className="break-words rounded-md border border-destructive/50 bg-destructive/10 p-2 text-xs text-destructive">{error}</p>}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={requestClose} disabled={isCreating}>Cancel</Button>
              <Button type="submit" disabled={isCreating || collision || !!unavailable || !expiry || (!!needsConfirmation && !confirmedNever)}>
                {isCreating ? <RefreshCw className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" /> : null}
                {uncertain ? "Retry same request" : original ? "Issue replacement" : "Create token"}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

/** Takes a token away after a question that names its source and its last use. */
export function RevokeTokenDialog({ token, onRevoked, onClose, finalFocus }: { token: ApiToken; onRevoked: () => Promise<void>; onClose: () => void; finalFocus: () => HTMLElement | null }) {
  const { formatTime } = useTimeFormat()
  const [error, setError] = useState<string | null>(null)
  const [isRevoking, setIsRevoking] = useState(false)

  const revoke = async () => {
    setIsRevoking(true)
    setError(null)

    try {
      await revokeApiToken(token.name)
    } catch (error_) {
      setError(error_ instanceof Error ? apiErrorMessage(error_) : "Failed to revoke the token")
      setIsRevoking(false)

      return
    }

    toast.success(`Token ${token.name} revoked`)
    onClose()
    await onRevoked()
  }

  return (
    <AlertDialog open onOpenChange={(open, details) => { if (isRevoking) details.cancel(); else if (!open) onClose() }}>
      <AlertDialogContent finalFocus={finalFocus}>
        <AlertDialogHeader>
          <AlertDialogTitle>Revoke {token.name}?</AlertDialogTitle>
          <AlertDialogDescription render={<div />} className="space-y-2 text-pretty">
            <p>
              {token.scope === "ingest" ? <>Bound to source <span className="font-mono">{token.source}</span>. </> : <>Scope {token.scope}. </>}
              Last used {token.last_used_at ? <time dateTime={token.last_used_at}>{formatTime(token.last_used_at)}</time> : "not recorded"}.
            </p>
            <p>Every request with this token gets 401 from its next request on. Revoking cannot be undone, and the name is never reused.</p>
          </AlertDialogDescription>
        </AlertDialogHeader>
        {error ? <p role="alert" className="wrap-anywhere text-destructive">{error}</p> : null}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={isRevoking}>Cancel</AlertDialogCancel>
          <Button onClick={() => { void revoke() }} disabled={isRevoking} className="bg-destructive text-destructive-foreground hover:bg-destructive/90">
            {isRevoking ? <RefreshCw className="animate-spin motion-reduce:animate-none" aria-hidden="true" /> : null}
            Revoke
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
