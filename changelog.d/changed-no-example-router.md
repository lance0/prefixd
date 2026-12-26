### Changed

- **Fresh installs start without an example router neighbor.** The shipped
  `configs/rustbgpd.toml` and `configs/gobgp.conf` keep the documentation
  neighbor as a commented block, so a new speaker reports no BGP peers instead
  of an idle placeholder. The dashboard, `prefixdctl status` and `prefixdctl
  doctor` say that no router is set up and link to the
  [router configuration guide](../docs/how-to/deployment.md#router-configuration);
  with an active enforced rule, the existing warning that the rule is not
  exported stays. The FRR lab overlay mounts its own neighbor from
  `lab/compose/` and keeps the same behavior.
