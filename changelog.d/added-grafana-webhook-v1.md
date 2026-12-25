### Added

- `POST /v1/signals/alertmanager` now accepts Grafana Alerting's version `"1"`
  webhook contact point in addition to Alertmanager v4 (`"4"`). Version `"1"`
  resolved alerts without a stored firing of the exact ID match the newest
  `alertmanager` firing on the same POP with the same `fingerprint` and a
  `startsAt` at or before the resolve's `startsAt`, adopting its event ID so
  repeated resolves replay while late resolves leave newer firings untouched
  and lookup failures return retryable `503`. Version `"1"` also ignores
  Grafana `DatasourceNoData` and `DatasourceError` health alerts and resolved
  alerts annotated with `grafana_state_reason` of `NoData` or `Error`; see
  [API reference](../docs/reference/api.md#alertmanager-webhook) and
  [Grafana webhook setup](../docs/how-to/detectors/alertmanager.md#grafana-alerting-webhook-contact-point).
