### Upgrade notes

- **[Remove the example router neighbor from an existing speaker
  config](../docs/how-to/upgrading.md#example-router-neighbor).** Existing
  installs keep the old example `192.0.2.1` neighbor until it is removed from
  `configs/rustbgpd.toml` or `configs/gobgp.conf` and the speaker is recreated.
  Recreating the speaker ends its BGP sessions and withdraws its rules; prefixd
  announces active mitigations again. Keep real routers, and follow the section
  when Git refuses to replace an edited speaker config.
