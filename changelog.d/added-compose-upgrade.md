### Added

- `prefixdctl update apply` [upgrades the bundled rustbgpd installation](../docs/how-to/upgrading.md#upgrade-the-bundled-compose-installation)
  after testing a backup. If the new controller never becomes ready, it tries
  the old version once if the database checks pass. `prefixdctl update back`
  resumes an interrupted return or reports the running version if there
  is nothing to take back. Neither command restores a dump.
  With active leased rules, `--plan` and `apply` require `blackhole.lease_seconds`
  from 20 through 3,360.
