### Added

- An Admin can [send a manual blackhole to chosen transit
  providers](../docs/reference/api.md#blackhole-at-transit-providers) through the
  API, for at most one hour. Name them in the new configuration list
  [`blackhole.upstreams`](../docs/reference/configuration.md#transit-providers); your
  edge router needs a policy for each one. Detector bans and unbans never change or
  end such a rule: a ban on it answers with the new status `covered`.
- `upstreams` in the API and the `Providers:` lines of `prefixdctl mitigations get` show
  how far the route got: sent to your edge router, waiting for its session, or unknown
  with the reason. They cannot show whether a provider drops the traffic. After the end
  they name an edge router that was not connected and may still have the route.
- Health has the new reason `upstream_blackhole_not_sent`, and
  [`attack.ending`](../docs/how-to/alerting.md#blackholes-at-transit-providers) warns ten
  minutes before such a blackhole ends.
- The guide [blackhole at transit providers](../docs/how-to/transit-blackhole.md) goes from
  the router recipe and a practice test to removing a route by hand.
