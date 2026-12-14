const MITIGATE_NOW_EVENT = "prefixd:mitigate-now"

interface MitigateNowRouter {
  push(href: string): void
  replace(href: string, options?: { scroll?: boolean }): void
}

// Don't navigate away from the current filters or add a history entry to open a dialog.
// The mounted page acknowledges in place; if it has not subscribed yet (route still
// loading), the cancelable event goes unhandled and the deep link opens it on mount.
export function requestMitigateNow(pathname: string, router: MitigateNowRouter) {
  if (pathname === "/mitigations") {
    if (!window.dispatchEvent(new Event(MITIGATE_NOW_EVENT, { cancelable: true }))) return

    // The URL may lag a just-started navigation; keep only this page's own state.
    const onPage = window.location.pathname === pathname
    const params = new URLSearchParams(onPage ? window.location.search : "")
    params.set("mitigate", "true")
    router.replace(`${pathname}?${params.toString()}${onPage ? window.location.hash : ""}`, { scroll: false })

    return
  }

  router.push("/mitigations?mitigate=true")
}

export function subscribeMitigateNow(listener: () => void): () => void {
  const handler = (event: Event) => {
    event.preventDefault()
    listener()
  }

  window.addEventListener(MITIGATE_NOW_EVENT, handler)

  return () => window.removeEventListener(MITIGATE_NOW_EVENT, handler)
}
