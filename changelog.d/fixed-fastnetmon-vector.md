### Fixed

- A FastNetMon report of a GRE, ESP or other flood outside TCP, UDP and ICMP no
  longer gets a rule for the little TCP, UDP or ICMP beside it, and a flood of
  large UDP packets no longer gets one for the small ACKs beside it. The notify
  script and the native endpoint compare the leading protocol with all incoming
  traffic and
  [use `unknown`](../docs/how-to/detectors/fastnetmon.md#when-the-vector-is-unknown)
  when a rule for it would miss the flood.
- A direct flood on a DNS or NTP server that FastNetMon reports is no longer
  taken for amplification from the server's own port. Only sampled packets to
  the victim count toward
  [reflector ports](../docs/how-to/detectors/fastnetmon.md#udp-amplification).
- The native FastNetMon endpoint no longer classifies an ICMP flood as
  `syn_flood` because of a few SYN packets beside it.
