### Changed

- The native FastNetMon endpoint names an [attack that one of your own addresses
  sent](../docs/how-to/detectors/fastnetmon.md#outgoing-reports) by its outgoing
  counters. A sent SYN flood that got a few ACKs back was stored as `ack_flood`.
  Incoming reports, and outgoing ones that can get a rule, do not change.
