### Upgrade notes

- **[Check ICMP rules with ports](../docs/how-to/upgrading.md#icmp-rules-and-destination-ports).**
  Manual rules that combine `icmp` or `icmpv6` with `dst_ports` are refused with
  `400`, and `require_top_ports: true` no longer selects an `icmp_flood` playbook.
  Live ICMP rules with ports end at their deadline.
