### Upgrade notes

- **GoBGP on Compose has a new `gobgp-net` service.** Move `ports` and
  `networks` overrides from `gobgp` to `gobgp-net`, then run
  `docker compose --profile gobgp up -d --no-build` when no attack is running.
  GoBGP is recreated once, so BGP sessions drop and rules return after the
  controller's first pass. See
  [GoBGP network service](../docs/how-to/upgrading.md#gobgp-network-service).
