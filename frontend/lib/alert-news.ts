// What prefixd can tell a destination, in words. The names are those of the
// controller (`AlertEventType`), and a test compares them with its source.

interface News { event: string; label: string; help?: string }

/** What a destination can choose, in the order in which an operator thinks of it. */
export const NEWS: { group: string; news: News[] }[] = [
  {
    group: "Rules",
    news: [
      { event: "mitigation.created", label: "New rule" },
      { event: "mitigation.withdrawn", label: "Rule ended early" },
      { event: "mitigation.expired", label: "Rule expired" },
    ],
  },
  {
    group: "Attacks",
    news: [
      { event: "event.not_owned", label: "Attack on an unlisted address", help: "It is not in the inventory, so there is no rule" },
      { event: "event.outgoing_only", label: "Outgoing attack", help: "The detector reported it as outgoing only, so there is no rule" },
      { event: "attack.unprotected", label: "Attack without a rule", help: "An open attack has no rule, or one was refused" },
      { event: "attack.ending", label: "Rule of an open attack ends soon", help: "Nothing extends it, so the attack can go on without a rule" },
    ],
  },
]

/** They come only to a destination with `operations: true`, whatever it chose above. */
export const OPERATIONS_NEWS: News[] = [
  { event: "operations.degraded", label: "Problem in prefixd" },
  { event: "operations.recovered", label: "Problem is over" },
]

/** prefixd never sends these, but a stored choice can still have them. */
export const NEVER_SENT = new Set(["config.reloaded", "guardrail.rejected"])

const CHOICES = NEWS.flatMap(({ news }) => news)
const LABELS = new Map([...CHOICES, ...OPERATIONS_NEWS].map(({ event, label }) => [event, label]))

/** An event without words here is shown by its name. */
export const newsLabel = (event: string) => LABELS.get(event) ?? event

/** Stored events that the lists above do not offer. */
export const otherNews = (events: string[]) => events.filter((event) => !CHOICES.some((choice) => choice.event === event))

/** A choice in one line. No event at all means every one. */
export function newsWords(events: string[]): string {
  const sent = events.filter((event) => !NEVER_SENT.has(event))

  if (events.length === 0 || CHOICES.every(({ event }) => sent.includes(event))) return "All about rules and attacks"

  if (sent.length === 0) return "Nothing that prefixd sends"
  const known = [...CHOICES.flatMap(({ event, label }) => (sent.includes(event) ? [label] : [])), ...otherNews(sent)]

  return known.map((label, index) => (index === 0 || label.includes(".") ? label : label.charAt(0).toLowerCase() + label.slice(1))).join(", ")
}
