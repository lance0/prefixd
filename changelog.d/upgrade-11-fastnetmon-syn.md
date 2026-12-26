### Upgrade notes

- **[Replace installed copies of `prefixd-fastnetmon.sh` and check the
  `ack_flood`
  playbook](../docs/how-to/upgrading.md#fastnetmon-syn-and-ack-floods-in-the-notify-script).**
  Incoming TCP reports with a SYN rate at or below 60% of TCP (including zero
  SYN with both counters present) or no higher than UDP or ICMP now select
  `ack_flood` instead of `syn_flood` when traffic-share checks pass. The native
  JSON endpoint is unchanged.
