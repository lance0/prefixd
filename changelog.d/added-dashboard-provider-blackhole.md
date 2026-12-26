### Added

- An Admin can create a blackhole at chosen transit providers in the dashboard, and add
  providers or set a new end on a running one. A second step says what is lost and until
  when, and a provider without a test for the address family needs its own confirmation.
  The page of the rule shows how far the route to each provider got, and the lists show
  it in short. The Overview, the Live view and the wall say that the address has a
  blackhole at transit providers and that the attack can still go on. See [blackhole at transit
  providers](../docs/how-to/transit-blackhole.md#in-the-dashboard).
- `GET /v1/config/settings` has `blackhole` with the names and test dates of the transit
  providers, without their markers, networks and edge routers.
