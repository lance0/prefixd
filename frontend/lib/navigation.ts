/** Hides a page from roles the controller would refuse. */
type Requirement = "isOperator" | "isAdmin"

export interface Page {
  href: string
  label: string
  /** The letter after `g` that opens it. */
  key?: string
  requires?: Requirement
  /** Other words that find it in Search. */
  also: string
}

export interface Section {
  label: string
  pages: Page[]
}

export const NOW: Page = { href: "/", label: "Now", key: "o", also: "overview dashboard live" }

/** Reached from a rule, Search and its shortcut, not from the menu. */
export const ONE_ADDRESS: Page = { href: "/ip-history", label: "One address", key: "h", also: "ip history look up" }

export const HISTORY: Section = {
  label: "History",
  pages: [
    { href: "/mitigations", label: "Rules", key: "m", also: "mitigations" },
    { href: "/events", label: "Reports", key: "e", also: "events" },
    { href: "/correlation/groups", label: "Groups", also: "signal groups correlation" },
    { href: "/audit-log", label: "Changes", key: "a", requires: "isOperator", also: "audit log" },
  ],
}

export const SETTINGS: Section = {
  label: "Settings",
  pages: [
    { href: "/config", label: "Playbooks", key: "c", also: "configuration config" },
    { href: "/correlation", label: "Detectors", key: "r", also: "correlation signals sources webhook" },
    { href: "/inventory", label: "Customers", key: "i", also: "inventory speaker rules" },
    { href: "/admin?tab=safelist", label: "Protected addresses", also: "safelist administration" },
    { href: "/scrubbers", label: "Scrubbers", key: "s", also: "diversions" },
    { href: "/config?tab=alerting", label: "Alerts", also: "alerting notifications configuration" },
    { href: "/admin?tab=users", label: "Access", requires: "isAdmin", also: "users operators api tokens administration" },
    { href: "/admin", label: "System", key: "y", also: "administration status running settings reload update" },
  ],
}

export const ALL_PAGES: Page[] = [NOW, ...HISTORY.pages, ONE_ADDRESS, ...SETTINGS.pages]

export function pagesFor(pages: Page[], permissions: Record<Requirement, boolean>): Page[] {
  return pages.filter((page) => !page.requires || permissions[page.requires])
}

interface Place {
  /** Null for Now. */
  section: Section | null
  /** Its page in that section, if it has one. */
  href: string | null
}

/** The menu entry of an address. */
export function placeOf(pathname: string, tab: string | null): Place {
  switch (pathname) {
    case "/ip-history":
      return { section: HISTORY, href: null }
    case "/config":
      return { section: SETTINGS, href: tab === "alerting" ? "/config?tab=alerting" : "/config" }
    case "/admin":
      if (tab === "safelist") return { section: SETTINGS, href: "/admin?tab=safelist" }

      return { section: SETTINGS, href: tab === "users" || tab === "tokens" ? "/admin?tab=users" : "/admin" }
  }

  // One rule belongs to Now, where most people open it. A group belongs to its list.
  if (pathname.startsWith("/mitigations/")) return { section: null, href: null }

  if (pathname.startsWith("/correlation/groups/")) return { section: HISTORY, href: "/correlation/groups" }

  for (const section of [HISTORY, SETTINGS]) {
    if (section.pages.some(({ href }) => href === pathname)) return { section, href: pathname }
  }

  return { section: null, href: null }
}
