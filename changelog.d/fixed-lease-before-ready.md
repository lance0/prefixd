### Fixed

- A failed controller start no longer shortens a longer rustbgpd lease to
  `blackhole.lease_seconds` or changes rules when the HTTP port is busy. A
  standby also preserves a longer lease until takeover; normal renewal and rule
  mutations begin only after the controller binds its port and records
  readiness.
