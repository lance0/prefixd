### Fixed

- **Alertmanager resolves close earlier firings of the same fingerprint and
  ignore Grafana outage and rule-edit alerts.** On both version `"4"` and
  version `"1"`, a matched resolved alert now closes every open firing of the
  same `fingerprint` on that source and POP at or before the end time so an
  earlier firing cannot hold the rule under `reports_end`. Both versions also
  ignore Grafana `DatasourceNoData` and `DatasourceError` alerts, firing alerts
  with `annotations.grafana_state_reason` of `NoData` or `Error`, and resolved
  alerts with `Updated` or any reason containing `NoData` or `Error` (returning
  HTTP `200` with `validation_failed`); `Error, KeepLast` firings and
  `Paused`/`RuleDeleted` resolves keep working; see the
  [Grafana Alerting webhook guide](../docs/how-to/detectors/grafana.md).
