### Fixed

- On the Compose `gobgp` profile, a restart or crash of GoBGP no longer cuts the
  controller off from PostgreSQL, GoBGP and its clients. The controller keeps
  running and announces its active rules again within one reconciliation
  interval, with the same IDs and deadlines. `prefixdctl update verify` accepts
  both the old and the new
  [layout](../docs/how-to/deployment.md#docker-gobgp-profile).
