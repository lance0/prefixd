### Added

- `POST /v1/signals/alertmanager` now accepts Grafana Alerting's version `"1"`
  webhook contact point in addition to Alertmanager v4 (`"4"`). Version `"1"`
  resolved alerts without a stored firing of the exact ID match the newest
  `alertmanager` firing on the same POP with the same `fingerprint` at or
  before the later of `startsAt` and `endsAt`, adopting its event ID so
  repeated resolves replay while late resolves leave newer firings intact and
  lookup failures return retryable `503`; see the
  [Grafana Alerting webhook guide](../docs/how-to/detectors/grafana.md) and
  [API reference](../docs/reference/api.md#alertmanager-webhook).
