import type { ConfigAsset, ConfigCustomer, ConfigService } from "./api"
import { containsNetwork, overlap, parseNetwork, widthOf, withoutMapping, type Network } from "./destination"

// Which customer an address belongs to, as src/config/inventory.rs decides it.

interface Listed {
  customer: ConfigCustomer
  /** Its place in the file. */
  place: number
  text: string
  network: Network
}

/** The inventory, ready for many questions. */
export interface Ownership {
  /** By the bits of the prefix; two customers can list the same one. */
  prefixes: Map<string, Listed[]>
  lengths: { ipv4: number[]; ipv6: number[] }
  /** Whose a single address is. The last one in the file counts. */
  assets: Map<string, { customer: ConfigCustomer; service: ConfigService | null; asset: ConfigAsset }>
  /** Every address in the file, also one that another customer lists again. */
  listed: { customer: ConfigCustomer; network: Network }[]
}

/** An address that nobody owns has no customer. A service has single addresses, so a network has none. */
export type Owner =
  | { kind: "one"; customer: ConfigCustomer; prefix: string | null; service: ConfigService | null; asset: ConfigAsset | null; others: ConfigCustomer[] }
  /** A network that several customers list, or that is larger than what they list. */
  | { kind: "parts"; customers: ConfigCustomer[] }
  | { kind: "none" }

const keyOf = (ipv6: boolean, bits: bigint, length: number) => `${ipv6 ? 6 : 4}/${length}/${bits}`
const unique = (customers: ConfigCustomer[]) => [...new Set(customers)]

export function ownershipOf(customers: ConfigCustomer[]): Ownership {
  const prefixes: Ownership["prefixes"] = new Map()
  const assets: Ownership["assets"] = new Map()
  const listed: Ownership["listed"] = []
  const lengths = { ipv4: new Set<number>(), ipv6: new Set<number>() }
  const byId = new Map<string, ConfigCustomer>()

  for (const [place, entry] of customers.entries()) {
    // Two entries with one ID are one customer, and the first one describes it.
    const customer = byId.get(entry.customer_id) ?? entry
    byId.set(entry.customer_id, customer)

    for (const text of entry.prefixes) {
      const network = parseNetwork(text)

      if (!network) continue
      const key = keyOf(network.ipv6, network.bits, network.length)
      const same = prefixes.get(key)
      lengths[network.ipv6 ? "ipv6" : "ipv4"].add(network.length)

      if (same) same.push({ customer, place, text, network })
      else prefixes.set(key, [{ customer, place, text, network }])
    }

    for (const { service_id: id, assets: own } of entry.services) {
      const service = customer.services.find(({ service_id }) => service_id === id) ?? null

      for (const asset of own) {
        const network = parseNetwork(asset.ip)

        if (!network) continue
        assets.set(keyOf(network.ipv6, network.bits, network.length), { customer, service, asset })
        listed.push({ customer, network })
      }
    }
  }

  const longestFirst = (all: Set<number>) => [...all].toSorted((a, b) => b - a)

  return { prefixes, assets, listed, lengths: { ipv4: longestFirst(lengths.ipv4), ipv6: longestFirst(lengths.ipv6) } }
}

/** The listed prefixes around a network, in the order of the file. */
function around({ prefixes, lengths }: Ownership, { ipv6, bits, length }: Network): Listed[] {
  return lengths[ipv6 ? "ipv6" : "ipv4"]
    .flatMap((shorter) => (shorter <= length && prefixes.get(keyOf(ipv6, bits >> BigInt(length - shorter), shorter)) || []))
    .toSorted((a, b) => a.place - b.place)
}

export function ownerOf(ownership: Ownership, asked: Network): Owner {
  const network = withoutMapping(asked)
  const listed = around(ownership, network)
  const closestFirst = listed.toSorted((a, b) => b.network.length - a.network.length || a.place - b.place)

  if (network.length === widthOf(network)) {
    const own = ownership.assets.get(keyOf(network.ipv6, network.bits, network.length))
    const customer = own?.customer ?? closestFirst[0]?.customer

    if (!customer) return { kind: "none" }

    return {
      kind: "one", customer, service: own?.service ?? null, asset: own?.asset ?? null,
      prefix: closestFirst.find((entry) => entry.customer === customer)?.text ?? null,
      others: unique(listed.map((entry) => entry.customer)).filter((other) => other !== customer),
    }
  }

  // A network has an owner only when one customer lists all of it and no other one any of it.
  const partOf = [...ownership.prefixes.values()].flat().filter((entry) => overlap(entry.network, network)).toSorted((a, b) => a.place - b.place)

  const withAddress = ownership.listed.filter((entry) => containsNetwork(network, entry.network))
  const customers = unique([...partOf.map((entry) => entry.customer), ...withAddress.map((entry) => entry.customer)])

  if (customers.length === 0) return { kind: "none" }

  return customers.length === 1 && listed.length > 0 ? { kind: "one", customer: customers[0], prefix: listed[0].text, service: null, asset: null, others: [] } : { kind: "parts", customers }
}
