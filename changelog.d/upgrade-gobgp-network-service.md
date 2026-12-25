### Upgrade notes

- **GoBGP on Compose: move `ports` overrides from `gobgp` to `gobgp-net`. A
  leftover `ports: !reset []` publishes port 179 again without a warning.**
  Before `up -d`, check with
  `docker compose --profile gobgp config gobgp-net | grep -E 'host_ip|target|published'`;
  no output means no published port. Move `networks` overrides too and repeat a
  `logging` override for `gobgp-net`. When no attack is running, stop
  `prefixd-gobgp`, then run `docker compose --profile gobgp up -d --no-build`.
  GoBGP is recreated once, so BGP sessions drop and rules return after the
  controller's first pass. See
  [GoBGP network service](../docs/how-to/upgrading.md#gobgp-network-service).
