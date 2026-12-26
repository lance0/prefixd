### Changed

- The native FastNetMon endpoint now classifies
  [attacks sent by owned addresses](../docs/how-to/detectors/fastnetmon.md#outgoing-reports)
  from outgoing counters instead of return traffic, so a sent SYN flood with
  returned ACKs is no longer stored as `ack_flood`. Incoming reports and
  outgoing reports that create rules are unchanged.
