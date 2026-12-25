### Fixed

- **Alertmanager resolves close earlier firings of the same fingerprint and
  ignore Grafana outage and rule-edit alerts.** On both version `"4"` and
  version `"1"`, a resolved alert closes every open firing of the same source,
  POP, fingerprint and address started at or before its end time, even when its
  own firing is not stored; a future `endsAt` counts as now and never precedes
  `startsAt`. Grafana `DatasourceNoData`/`DatasourceError` alerts with the
  `rulename` label and the exact `Updated`, `Error`, `NoData` and `", KeepLast"`
  state reasons are ignored with HTTP `200` and `validation_failed`; plain
  Alertmanager rules and other reasons still work. See the
  [Grafana Alerting webhook guide](../docs/how-to/detectors/grafana.md).
