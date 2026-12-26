### Added

- **[Blackhole at transit providers](../docs/how-to/transit-blackhole.md).** When an
  attack fills a transit link, an Admin can have chosen transit providers drop the
  traffic before it reaches the network, for at most one hour. The address is then
  offline for everyone who comes through those providers. Name them in the new list
  [`blackhole.upstreams`](../docs/reference/configuration.md#transit-providers); the
  edge router needs a policy for each one, with recipes for Junos and FRR. Detectors
  never create, change or end such a rule: a ban on it answers with the new status
  `covered`. Tested on FRR routers in a lab, not with traffic or a real provider.
- The [API](../docs/reference/api.md#blackhole-at-transit-providers) takes the
  providers in `upstreams`, and a provider without a test date needs its own
  confirmation.
- `upstreams` in the API and the `Providers:` lines of `prefixdctl mitigations get` show
  how far the route got: sent to your edge router, waiting for its session, or unknown
  with the reason. They cannot show whether a provider drops the traffic. After the end
  they name an edge router that was not connected and may still have the route.
- Health has the new reason `upstream_blackhole_not_sent`, and
  [`attack.ending`](../docs/how-to/alerting.md#blackholes-at-transit-providers) warns ten
  minutes before such a blackhole ends.
- The guide goes from the router recipe and a practice test to removing a route by hand.
