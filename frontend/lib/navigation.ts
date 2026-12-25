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

export const OVERVIEW: Page = { href: "/", label: "Overview", key: "o", also: "now dashboard start" }

export const LIVE: Page = { href: "/?view=live", label: "Live", also: "overview" }

/** The Live view on a screen that nobody touches. */
export const WALL: Page = { href: `${LIVE.href}&wall=1`, label: "Wall mode", also: "live full screen tv kiosk" }

/** In the session storage: the query of the wall that a sign-in goes back to. */
export const RETURN_KEY = "prefixd-return-to-wall"

export const isWall = (pathname: string, query: Pick<URLSearchParams, "get">) => pathname === OVERVIEW.href && query.get("wall") === "1"

/** The menu, in its order. A section with one page has no menu of its own. */
export const SECTIONS: Section[] = [
  { label: "Overview", pages: [OVERVIEW] },
  { label: "Rules", pages: [{ href: "/mitigations", label: "Rules", key: "m", also: "mitigations" }] },
  { label: "Attacks", pages: [{ href: "/correlation/groups", label: "Attacks", also: "signal groups correlation" }] },
  {
    label: "History",
    pages: [
      { href: "/events", label: "Reports", key: "e", also: "events" },
      { href: "/audit-log", label: "Changes", key: "a", requires: "isOperator", also: "audit log" },
      { href: "/ip-history", label: "One address", key: "h", also: "ip history look up" },
      { href: "/outgoing-attacks", label: "Outgoing attacks", also: "infected customers senders abuse" },
    ],
  },
  { label: "Playbooks", pages: [{ href: "/config", label: "Playbooks", key: "c", also: "configuration config" }] },
  {
    label: "Settings",
    pages: [
      { href: "/correlation", label: "Detectors", key: "r", also: "correlation signals sources webhook" },
      { href: "/inventory", label: "Customers", key: "i", also: "inventory" },
      { href: "/admin?tab=safelist", label: "Protected addresses", also: "safelist administration" },
      { href: "/scrubbers", label: "Scrubbers", key: "s", also: "diversions" },
      { href: "/config?tab=alerting", label: "Alerts", also: "alerting notifications configuration" },
      { href: "/admin?tab=users", label: "Access", requires: "isAdmin", also: "users operators api tokens administration" },
      { href: "/admin", label: "System", key: "y", also: "administration status running settings speaker rules reload update" },
    ],
  },
]

export const ALL_PAGES: Page[] = SECTIONS.flatMap(({ pages }) => pages)

export function pagesFor(pages: Page[], permissions: Record<Requirement, boolean>): Page[] {
  return pages.filter((page) => !page.requires || permissions[page.requires])
}

interface Place {
  section: Section
  /** The page of that section that is open. */
  href: string
}

/** The menu entry of an address. */
export function placeOf(pathname: string, tab: string | null): Place {
  const href = pathname === "/config" && tab === "alerting" ? "/config?tab=alerting"
    : pathname === "/admin" && tab === "safelist" ? "/admin?tab=safelist"
      : pathname === "/admin" && (tab === "users" || tab === "tokens") ? "/admin?tab=users"
        // One rule and one attack belong to their lists.
        : pathname.startsWith("/mitigations/") ? "/mitigations"
          : pathname.startsWith("/correlation/groups/") ? "/correlation/groups"
            : pathname

  const section = SECTIONS.find(({ pages }) => pages.some((page) => page.href === href))

  return section ? { section, href } : { section: SECTIONS[0], href: OVERVIEW.href }
}
