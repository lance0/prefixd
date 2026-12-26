### Fixed

- The [manual retention SQL](../docs/how-to/troubleshooting.md#database-growth)
  now keeps paused reports whose pause record is missing, reports that decided
  an unban, reports of unended attacks, and reports whose
  `outcome_mitigation_ids` names a retained rule. Rows an earlier run deleted
  cannot be restored; a repeat of such an unban event ID is decided afresh.
