### Fixed

- Compose no longer leaves a partial starting file after a failed copy. If a
  previous start ran out of space, check `correlation.yaml` before restarting:
  an empty file disables correlation and attack endings. Restore the intended
  contents, or remove the empty file to install the default on the next start.
- `prefixdctl migrations` now exits 1 and writes to stderr when the migration
  table is missing, including with `-f json`.
