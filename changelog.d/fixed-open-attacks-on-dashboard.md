### Fixed

- **The dashboard no longer says "All quiet" during an open attack.** A detector
  that reports the end of an attack can be silent until then. The dashboard now
  counts [open attacks](../docs/reference/api.md#open-attacks) without a rule
  whatever the age of the last report, and a rule at another POP no longer hides
  one. Events in the API name their POP in `pop`.
