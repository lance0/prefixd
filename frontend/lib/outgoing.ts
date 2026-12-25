import type { AttackSender, OutgoingReportResponse, SentAttack } from "./api"
import { formatBps } from "./format"
import { VECTOR_OPTIONS } from "./rule-row"

// What an operator passes on about one address that sent attacks.

/** All that the text and the CSV may know. The customer, the detectors and the POPs are not for others. */
export type Sent = Pick<AttackSender, "address" | "attack_count" | "day_count" | "max_bps" | "max_pps"> & {
  attacks: Pick<SentAttack, "first_at" | "last_at" | "kinds" | "max_bps" | "max_pps" | "reports">[]
}

export type Period = Pick<OutgoingReportResponse, "start" | "end">

const UTC_DAY = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "long", day: "numeric" })

const utcYear = (time: string) => new Date(time).getUTCFullYear()

function periodWords({ start, end }: Period): string {
  return `Between ${UTC_DAY.format(new Date(start))}${utcYear(start) === utcYear(end) ? "" : `, ${utcYear(start)}`} and ${UTC_DAY.format(new Date(end))}, ${utcYear(end)}`
}

const moment = (time: string) => `${UTC_DAY.format(new Date(time))} at ${new Date(time).toISOString().slice(11, 16)} UTC`

/** The rate of the dashboard in the unit that customers know from their contract. */
const bitRate = (bps: number) => formatBps(bps).replace("\u00a0", " ").replace("Kb", "kb").replace("bps", "bit/s")

/** A friendly text about one address, to send by hand. Its times are UTC. */
export function customerText({ address, attack_count: count, day_count: days, max_bps: bps, max_pps: pps, attacks }: Sent, period: Period): string {
  const last = moment(attacks[0].first_at)
  const sent = new Set(attacks.flatMap(({ kinds }) => kinds))
  const known = VECTOR_OPTIONS.filter(({ value }) => value !== "unknown" && sent.has(value)).map(({ label }) => `${label}, `).join("")
  const often = count === 1 ? `once, on ${last}.` : `${count.toLocaleString("en-US")} times, on ${days === 1 ? "one day" : `${days} different days`}. The last time was on ${last}.`

  return `Subject: Unusual traffic from your internet connection

Hello,

we noticed unusual traffic from your connection. ${periodWords(period)}, the address ${address} sent what looks like attack traffic to other networks ${often}

This usually does not mean that you did anything wrong. Often a device was infected and nobody noticed, for example a camera, a router, a TV box or a computer.

What usually helps:

1. Unplug devices that you don't know or no longer use.
2. Install the updates for your router, cameras and computers.
3. Change passwords that are still the original ones, starting with the router.
4. Run a virus scan on your computers.

We only see the address, not which device or person used it. If several people share your connection, please ask them too. If you were sending a lot of data on purpose, for example a large backup, just let us know.

For a technician: ${known}up to ${bitRate(bps)} and ${pps.toLocaleString("en-US")} packets per second.${sent.has("udp_amplification") ? " A service on your side, such as DNS or time (NTP), may answer requests from everyone and be misused." : ""}

If you need help, reply to this message.

Kind regards
`
}

export const SENT_CSV = [
  "address", "period_start_utc", "period_end_utc", "attack_first_report_utc", "attack_last_report_utc", "kind",
  "highest_bits_per_second", "highest_packets_per_second", "reports",
]

export function sentCsvRows({ address, attacks }: Sent, { start, end }: Period): string[][] {
  return attacks.map((attack) => [
    address, start, end, attack.first_at, attack.last_at, attack.kinds.join(" "),
    String(attack.max_bps), String(attack.max_pps), String(attack.reports),
  ])
}
