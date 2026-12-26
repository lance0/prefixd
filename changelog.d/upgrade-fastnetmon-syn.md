### Upgrade notes

- Replace installed copies of `prefixd-fastnetmon.sh` and check the
  `ack_flood` playbook. Incoming TCP reports with a nonzero SYN rate at or below 60%
  of TCP, or no higher than UDP or ICMP, now select `ack_flood` instead of
  `syn_flood` when the traffic share checks pass. With both counters present,
  zero SYN also selects `ack_flood` even without an ACK sample. The native
  JSON endpoint is unchanged.
