### Added

- **Operational alerts when a router session stays down.** Once a router that
  has been established stays down for at least a minute, prefixd adds
  `router_session_down` to the POP's controller incident even when no
  mitigation rule is active. A router that never connected does not alert, and
  more routers going down update the open incident without sending another
  alert
  ([alerting guide](../docs/how-to/alerting.md#when-a-router-session-goes-down),
  [API reference](../docs/reference/api.md#get-detailed-health)).
