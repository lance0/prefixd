### Added

- `POST /v1/signals/alertmanager` accepts Grafana alerting webhook payloads
  with version `"1"` alongside Alertmanager version `"4"`. The fields read
  from both formats have the same meaning.
