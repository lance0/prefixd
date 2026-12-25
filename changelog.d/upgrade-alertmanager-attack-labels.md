### Upgrade notes

- Alertmanager setups that relied on `labels.instance` for `victim_ip` or
  `labels.alertname` for `vector` stop creating rules. Add `labels.victim_ip`
  and `labels.vector` to attack alerts, route them by an operator-owned label,
  and follow [Alertmanager attack labels](../docs/how-to/upgrading.md#alertmanager-attack-labels)
  for the relabeling.
