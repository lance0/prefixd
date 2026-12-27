### Added

- Manual FlowSpec rules can match one exact ICMP type or code (`icmp_type`,
  `icmp_code`, 0-255) on IPv4 `icmp` and IPv6 `icmpv6` behind
  `guardrails.allow_icmp_type_code_match`, for manual discard, police, VPN mark
  and source-only rules. See [ICMP type and code
  matches](../docs/reference/api.md#icmp-type-and-code-matches) and the
  [downgrade
  procedure](../docs/how-to/upgrading.md#icmp-type-and-code-matches-and-downgrade).
