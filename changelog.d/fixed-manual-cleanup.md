### Fixed

- The [manual retention SQL](../docs/how-to/troubleshooting.md#database-growth)
  now keeps paused reports whose pause record is missing, and reports whose
  `outcome_mitigation_ids` name a rule that is kept. Rows that an earlier run
  deleted cannot be restored.
