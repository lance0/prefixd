### Added

- An attack that a blackhole at transit providers covers stays visible in the dashboard
  as long as the blackhole runs, also when its last report is old. `GET /v1/events` lists
  these attacks with the new value `covered` of the filter
  [`attack`](../docs/reference/api.md#list-events).
