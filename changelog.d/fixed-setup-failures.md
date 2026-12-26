### Fixed

- Compose setup no longer leaves partial default files on a full disk. After a
  full disk, check `correlation.yaml` for empty or truncated content, restore or
  remove it, and run `docker compose --profile <profile> up -d` (`restart` does
  not install defaults).
- `prefixdctl migrations` now exits 1 and writes to stderr when
  `schema_migrations` is missing, including with `-f json`.
