### Fixed

- **Alertmanager resolves close earlier firings of the same fingerprint and
  ignore Grafana outage and rule-edit alerts.** On both version `"4"` and
  version `"1"`, a resolved alert closes every open firing of the same source,
  POP, fingerprint and address started at or before its end time (`startsAt` on
  version `"4"`; `endsAt`, capped at now and never earlier than `startsAt`, on
  version `"1"`), even when its own firing is not stored. Grafana
  `DatasourceNoData`/`DatasourceError` alerts with `labels.rulename`, firing
  alerts with exact `Error`/`NoData`, and resolved alerts with exact `Updated`,
  `Error`, `NoData`, `Error, KeepLast`, or `NoData, KeepLast` state reasons are
  ignored with HTTP `200` and `validation_failed`; firing `KeepLast` alerts,
  plain Alertmanager rules and other reasons still work. See the
  [Grafana Alerting webhook guide](../docs/how-to/detectors/grafana.md).
