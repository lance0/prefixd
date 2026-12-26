### Added

- **Direct Grafana Alerting webhook support.** `POST /v1/signals/alertmanager`
  now accepts Grafana Alerting version `"1"` webhooks alongside Alertmanager v4
  (`"4"`). Resolved v1 alerts close earlier open firings of the same fingerprint
  at or before `endsAt` (bounded by `startsAt` and now); Grafana
  `DatasourceNoData`/`DatasourceError` alerts and outage or rule-edit state
  reasons are ignored with HTTP `200` and `validation_failed`
  ([guide](../docs/how-to/detectors/grafana.md),
  [API](../docs/reference/api.md#alertmanager-webhook)).
