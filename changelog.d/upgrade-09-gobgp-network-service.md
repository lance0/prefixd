### Upgrade notes

- **[GoBGP on Compose: move `ports` and `networks` overrides from `gobgp` to
  `gobgp-net`](../docs/how-to/upgrading.md#gobgp-network-service).** A leftover
  `ports: !reset []` on `gobgp` publishes port 179 again without a warning;
  verify `gobgp-net` ports first and repeat any `logging` override there. Stop
  `prefixd-gobgp` in a quiet window and run `docker compose --profile gobgp up
  -d --no-build`. GoBGP recreates once, dropping BGP sessions briefly.
