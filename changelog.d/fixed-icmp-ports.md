### Fixed

- **ICMP rules no longer carry ports.** An `icmp_flood` ban with destination
  ports created a rule that matches no packet and was reported as mitigated.
  Policy now [drops the ports](../docs/reference/api.md#destination-ports-and-splitting)
  and matches ICMP to the victim.
