### Added

- `prefixdctl update apply` [upgrades the bundled rustbgpd installation](../docs/how-to/upgrading.md#upgrade-the-bundled-compose-installation)
  after testing a backup. If the new controller never becomes ready, it tries
  the old version once without discarding accepted work. `prefixdctl update back`
  resumes an interrupted return. Neither command restores a dump.
