### Added

- Documented and lab-tested the
  [Junos upstream-blackhole router recipe](../docs/reference/vendors.md#juniper-junos--guarded-upstream-blackhole-recipe)
  on a virtual router running Junos 25.4R1.12 with rustbgpd 0.90.1
  ([receipt](../docs/reference/qualification/upstream-blackhole-junos-2026-12-25.md)),
  covering IPv4 and IPv6 provider isolation, chained export policies, import
  guards, local discard, withdrawal, speaker session loss, and rollback. The test
  injected the routes at the speaker, without prefixd.
