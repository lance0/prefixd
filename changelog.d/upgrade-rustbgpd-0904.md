### Upgrade notes

- **[Move rustbgpd to 0.90.4](../docs/how-to/upgrading.md#move-rustbgpd-to-0904).**
  Compose now pins rustbgpd 0.90.4; the minimum stays 0.88.0, and 0.90.0 to
  0.90.3 remain accepted. Run `rustbgpd --check --strict` with 0.90.4 before
  replacing the speaker: 0.90.4 refuses blank `[peer_groups]` or
  `[policy.neighbor_sets]` names, neighbor `0.0.0.0`, and
  `slow_peer_isolation = true` with effective `slow_peer_duration = 0`.
  Recreating the speaker ends its BGP sessions and withdraws its rules; prefixd
  announces active mitigations again.
