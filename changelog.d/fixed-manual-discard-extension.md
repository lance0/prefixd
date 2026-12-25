### Fixed

- **A detector no longer prolongs an operator's discard of all traffic.** An
  `unknown` ban without ports extended a manual discard with protocol `any` and
  no ports. It is now
  [refused](../docs/reference/api.md#ingest-attack-event) with
  `destination_ports_required`, and the manual rule keeps its deadline. Rules
  that a playbook created still extend, except
  [live rules from 0.30.0](../docs/how-to/upgrading.md#live-discards-of-all-traffic).
