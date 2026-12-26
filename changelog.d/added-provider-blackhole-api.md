### Added

- An Admin can [send a manual blackhole to chosen transit
  providers](../docs/reference/api.md#blackhole-at-transit-providers) through the
  API, for at most one hour. Name them in the new configuration list
  [`blackhole.upstreams`](../docs/reference/configuration.md#transit-providers); your
  edge router needs a policy for each one. Detector bans and unbans never change or
  end such a rule: a ban on it answers with the new status `covered`. prefixd does
  not show yet whether a provider got the route.
