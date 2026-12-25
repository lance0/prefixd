### Fixed

- Alertmanager attack reports now read only `labels.victim_ip` and
  `labels.vector`; `labels.instance` and `labels.alertname` are ordinary alert
  labels. An alert without both labels is reported as a `validation_failed`
  item with no event or rule, and other alerts in its batch are still
  processed. A resolve without them reads the missing values from its stored
  firing, so a firing opened by 0.31.0 from `labels.instance` still ends. See
  the [API reference](../docs/reference/api.md#alertmanager-webhook).
