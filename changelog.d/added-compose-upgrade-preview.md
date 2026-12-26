### Added

- `prefixdctl update apply X.Y.Z --plan` [previews a Compose upgrade](../docs/reference/cli.md#preview-a-compose-upgrade), including manual steps and reasons to stop. It caches the target controller image for the configuration check without changing the deployment.
  With active leased rules, the preview requires `blackhole.lease_seconds` from 20 through 3,360.
