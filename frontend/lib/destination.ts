/** A parsed manual destination. The controller remains authoritative for admission. */
export interface Destination {
  prefix: string
  prefixLength: number
  maxLength: 32 | 128
  ipv6: boolean
  isCidr: boolean
  networkAligned: boolean
}

function ipv4Bytes(value: string): number[] | null {
  const parts = value.split(".")

  return parts.length === 4 && parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)
    ? parts.map(Number)
    : null
}

/** The 4 or 16 bytes of an address without a length, or null. */
function addressBytes(address: string): number[] | null {
  const ipv4 = ipv4Bytes(address)

  if (ipv4) return ipv4

  if (!address.includes(":") || !/^[0-9a-fA-F:.]+$/.test(address)) return null

  try {
    // URL validates IPv6 syntax and converts embedded IPv4 into hex groups.
    const canonical = new URL(`http://[${address}]/`).hostname.slice(1, -1)
    const halves = canonical.split("::")
    const left = halves[0] ? halves[0].split(":") : []
    const right = halves[1] ? halves[1].split(":") : []
    const groups = halves.length === 1 ? left : [...left, ...Array<string>(8 - left.length - right.length).fill("0"), ...right]

    return groups.length === 8 ? groups.flatMap((group) => [Number.parseInt(group, 16) >> 8, Number.parseInt(group, 16) & 255]) : null
  } catch {
    return null
  }
}

/** Parse an IP or conventional CIDR without silently accepting host bits. */
export function parseDestination(value: string): Destination | null {
  const [address, length, extra] = value.trim().split("/")
  const isCidr = length !== undefined

  if (extra !== undefined || (isCidr && !/^\d{1,3}$/.test(length))) return null
  const bytes = addressBytes(address)

  if (!bytes) return null
  const ipv6 = bytes.length === 16
  const maxLength = ipv6 ? 128 : 32
  const prefixLength = isCidr ? Number(length) : maxLength

  if (prefixLength > maxLength) return null

  const network = bytes.map((byte, index) => {
    const hostBits = Math.max(0, Math.min(8, (index + 1) * 8 - prefixLength))

    return byte & (255 << hostBits)
  })

  const networkAligned = bytes.every((byte, index) => byte === network[index])

  const networkAddress = ipv6
    ? new URL(`http://[${Array.from({ length: 8 }, (_, index) => ((network[index * 2] << 8) | network[index * 2 + 1]).toString(16)).join(":")}]/`).hostname.slice(1, -1)
    : network.join(".")

  return { prefix: `${networkAddress}/${prefixLength}`, prefixLength, maxLength, ipv6, isCidr, networkAligned }
}

/** A network as a number, to compare many of them. One address is a network of its own. */
export interface Network {
  ipv6: boolean
  /** The bits of the network, without those of the host. */
  bits: bigint
  length: number
}

export const widthOf = ({ ipv6 }: Pick<Network, "ipv6">) => (ipv6 ? 128 : 32)

/** Host bits are ignored, as the controller does when it compares networks. */
export function parseNetwork(value: string): Network | null {
  const [address, length, extra] = value.trim().split("/")
  const bytes = extra === undefined && (length === undefined || /^\d{1,3}$/.test(length)) ? addressBytes(address) : null

  if (!bytes) return null
  const width = bytes.length * 8
  const kept = length === undefined ? width : Number(length)

  if (kept > width) return null
  let bits = BigInt(0)

  for (let index = 0; index < bytes.length; index += 4) bits = (bits << BigInt(32)) | BigInt(((bytes[index] << 24) | (bytes[index + 1] << 16) | (bytes[index + 2] << 8) | bytes[index + 3]) >>> 0)

  return { ipv6: width === 128, bits: bits >> BigInt(width - kept), length: kept }
}

/** Whether all of `inner` is in `outer`. */
export const containsNetwork = (outer: Network, inner: Network) => outer.ipv6 === inner.ipv6 && outer.length <= inner.length && inner.bits >> BigInt(inner.length - outer.length) === outer.bits

export const overlap = (a: Network, b: Network) => containsNetwork(a, b) || containsNetwork(b, a)

/** An IPv4 address in its IPv6 form is stored and compared as the IPv4 address. */
export function withoutMapping(network: Network): Network {
  return network.ipv6 && network.length >= 96 && network.bits >> BigInt(network.length - 96) === BigInt(0xffff)
    ? { ipv6: false, bits: network.bits & ((BigInt(1) << BigInt(network.length - 96)) - BigInt(1)), length: network.length - 96 }
    : network
}

/**
 * One spelling for each address or network, to compare what the lists show. Close to
 * `canonical_destination` in src/domain/destination.rs, but not for text that goes to the
 * controller: a network of mapped IPv4 addresses is in hex groups here, and spaces around an
 * address are dropped. Other text stays as it is.
 */
export function canonicalAddress(value: string): string {
  const parsed = parseDestination(value)
  const network = parseNetwork(value)

  if (!parsed?.networkAligned || !network) return value

  if (parsed.prefixLength < parsed.maxLength) return parsed.prefix
  const { ipv6, bits } = withoutMapping(network)

  return ipv6 ? parsed.prefix.slice(0, parsed.prefix.lastIndexOf("/")) : [24, 16, 8, 0].map((shift) => Number(bits >> BigInt(shift)) & 255).join(".")
}

/** Neither a network nor a source-only rule has a single destination history. */
export function mitigationTargetHref({ victim_ip }: { victim_ip: string }): string | null {
  return victim_ip === "any" || victim_ip.includes("/") ? null : `/ip-history?ip=${encodeURIComponent(victim_ip)}`
}
