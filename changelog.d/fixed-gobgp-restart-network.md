### Fixed

- On the Compose `gobgp` profile, restarting or crashing GoBGP no longer cuts
  the controller off from PostgreSQL, GoBGP, and clients. The controller stays
  up and re-announces active rules within one reconciliation interval with the
  same IDs and deadlines. `prefixdctl update verify` accepts both the old and
  new [layouts](../docs/how-to/deployment.md#docker-gobgp-profile).
