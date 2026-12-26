### Fixed

- Compose no longer leaves partial starting files. After a full disk, check
  `correlation.yaml` for empty or cut-off content. Restore it, or remove it
  and run `docker compose --profile <profile> up -d` to install the default.
  `docker compose restart` does not install it.
- `prefixdctl migrations` now exits 1 and writes to stderr when the migration
  table is missing, including with `-f json`.
