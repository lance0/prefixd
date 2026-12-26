### Added

- **[Blackhole at transit providers](../docs/how-to/transit-blackhole.md).**
  Admins can send a manual blackhole (maximum one hour) to chosen providers in
  [`blackhole.upstreams`](../docs/reference/configuration.md#transit-providers)
  via the [dashboard](../docs/how-to/transit-blackhole.md#in-the-dashboard) or
  [API](../docs/reference/api.md#blackhole-at-transit-providers), taking the
  address offline behind those providers. Untested providers need confirmation;
  detector bans answer `covered`. Lab only, no real traffic or provider: tested
  on FRR and as a speaker-only
  [Junos recipe](../docs/reference/vendors.md#juniper-junos--guarded-upstream-blackhole-recipe)
  ([receipt](../docs/reference/qualification/upstream-blackhole-junos-2026-12-25.md)).
- **Change live provider blackholes and view edge status.** Admins can add
  providers or extend expiry (up to one hour) via
  [`POST /v1/mitigations/{id}/upstreams`](../docs/reference/api.md#change-upstream-blackhole),
  `prefixdctl mitigations upstreams`, or the dashboard without withdrawing. API
  `upstreams` and `prefixdctl mitigations get` report edge status (not provider
  drop); health adds `upstream_blackhole_not_sent`, and
  [`attack.ending`](../docs/how-to/alerting.md#blackholes-at-transit-providers)
  warns 10 minutes before expiry in enforced mode.
- **VPN scope warning and blackhole settings.** With a VPN default scope, the
  dashboard, `GET /v1/config/settings`, and
  [manual blackhole](../docs/reference/api.md#manual-blackhole) creation
  responses warn that the global route may not affect VRF traffic.
  `GET /v1/config/settings` adds `blackhole` (`enabled`, `leased`,
  `max_ttl_seconds`, provider names and test dates, and any warning), omitting
  markers, networks, and edge routers.
