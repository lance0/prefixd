### Added

- Operational alerts now open `router_session_down` on the POP's `controller`
  incident when a router session previously seen enabled and Established stays
  down across fresh reconciliation reads for at least
  `max(60 s, 2 × reconciliation_interval_seconds)`, even when no mitigation
  rule is active. Never-up peers do not page, additional down peers update the
  incident `detail` text without sending a new alert, failed/stale/unsupported
  reads preserve open incidents, and disabled or removed peers retire after the
  hold without being reported as established again
  ([alerting guide](../docs/how-to/alerting.md#when-a-router-session-goes-down),
  [API reference](../docs/reference/api.md#get-detailed-health)).
