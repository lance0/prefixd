"use client"

import { useEffect, useId, useRef, useState, type ReactNode } from "react"
import { RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"
import { checkForUpdates, type UpdateCheckResult } from "@/lib/update-check"

function ExternalLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer" className="underline underline-offset-4 hover:text-foreground">
      {children}
    </a>
  )
}

const titles = {
  update_available: "Update available",
  same_version: "Same version",
  ahead: "Ahead of the latest release",
}

function UpdateResult({ result }: { result: UpdateCheckResult }) {
  if ("message" in result) {
    return (
      <>
        <p className="font-medium text-destructive">Check failed</p>
        <p className="text-destructive">{result.message}</p>
      </>
    )
  }

  const route = result.state === "update_available" ? result.route : null
  const hop = route?.firstHop

  return (
    <>
      <p className="font-medium text-foreground">{titles[result.state]}</p>
      <p>Running <span className="font-mono">{result.current}</span>; latest published is <span className="font-mono">{result.latest}</span>.</p>
      <div className="flex flex-wrap gap-x-3 gap-y-1 text-foreground">
        <ExternalLink href={result.releaseNotesUrl}>Release notes for v{result.latest}</ExternalLink>
        {route && (
          <ExternalLink href={route.href}>
            {hop ? `Upgrade guide: ${hop.from} → ${hop.to}` : "Upgrade guide"}
          </ExternalLink>
        )}
      </div>
      {route?.manualReview && <p>Could not confirm an upgrade path. Review the guide manually.</p>}
      {route?.moreSteps && <p>Start with this step. The guide has more steps to reach {result.latest}.</p>}
      {route && <p>Restarting ends active diversions and can let leased rules lapse.</p>}
      {result.state === "same_version" && <p>Matching version numbers do not identify a released build.</p>}
      {result.state === "ahead" && <p>No downgrade is suggested.</p>}
    </>
  )
}

export function UpdateCheck({ currentVersion }: { currentVersion: string }) {
  // Discard both the result and the in-flight request when the observed version changes.
  return <ReleaseStatus key={currentVersion} version={currentVersion} />
}

function ReleaseStatus({ version }: { version: string }) {
  const disclosureId = useId()
  const [result, setResult] = useState<UpdateCheckResult | "checking" | null>(null)
  const request = useRef<AbortController | null>(null)
  const checking = result === "checking"

  useEffect(() => () => request.current?.abort(), [])

  async function check() {
    if (request.current) return

    const controller = new AbortController()
    request.current = controller
    setResult("checking")

    try {
      const outcome = await checkForUpdates(version, controller.signal)

      if (!controller.signal.aborted) setResult(outcome)
    } catch {
      if (!controller.signal.aborted) setResult({ state: "unavailable", current: version, message: "Could not check GitHub." })
    } finally {
      request.current = null
    }
  }

  return (
    <div className="space-y-2 text-pretty text-muted-foreground">
      <Button type="button" variant="outline" size="sm" className="max-w-full max-md:h-auto max-md:min-h-9 max-md:py-1 max-md:whitespace-normal" onClick={() => { void check() }} disabled={checking} aria-describedby={disclosureId}>
        <RefreshCw className={checking ? "size-4 motion-safe:animate-spin" : "size-4"} aria-hidden="true" />
        {checking ? "Checking…" : "Check for updates"}
      </Button>
      <p id={disclosureId} className="text-xs">Checks GitHub from this browser. GitHub sees the dashboard origin, not your credentials or controller version. Nothing is installed.</p>
      <div role="status" aria-atomic="true" className="space-y-1.5">
        {checking ? "Checking GitHub…" : result && <UpdateResult result={result} />}
      </div>
    </div>
  )
}
