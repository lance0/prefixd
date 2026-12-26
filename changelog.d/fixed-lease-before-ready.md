### Fixed

- A failed controller start no longer cuts a longer rustbgpd lease to
  `blackhole.lease_seconds`. A standby also preserves the longer lease until
  it takes over. Normal renewal resumes when the controller records readiness.
