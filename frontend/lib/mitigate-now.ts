const MITIGATE_NOW_EVENT = "prefixd:mitigate-now"

// Don't navigate away from the current filters or add a history entry to open a dialog.
export function requestMitigateNow(pathname: string, router: { push(href: string): void }) {
  if (pathname === "/mitigations") {
    window.dispatchEvent(new Event(MITIGATE_NOW_EVENT))

    return
  }

  router.push("/mitigations?mitigate=true")
}

export function subscribeMitigateNow(listener: () => void): () => void {
  window.addEventListener(MITIGATE_NOW_EVENT, listener)

  return () => window.removeEventListener(MITIGATE_NOW_EVENT, listener)
}
