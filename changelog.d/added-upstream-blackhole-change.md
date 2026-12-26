### Added

- An Admin can [change a live blackhole at transit
  providers](../docs/reference/api.md#change-upstream-blackhole): add providers or set a
  later end through `POST /v1/mitigations/{id}/upstreams` or `prefixdctl mitigations
  upstreams`. The rule keeps its ID, key, owner, next hop and communities; adding a
  provider appends its marker without a withdrawal. Providers cannot be removed one at
  a time: withdraw the whole rule. A new end is capped at one hour and, except for the
  first provider on a local rule, cannot be earlier than the current end. A real change
  clears a waiting unban deferral and is audited.
