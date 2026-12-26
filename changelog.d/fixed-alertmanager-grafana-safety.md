### Fixed

- **Alertmanager v4 resolves close earlier firings of the same fingerprint.** A
  resolved v4 alert now closes every open firing of the same source, POP,
  fingerprint, and address started at or before `startsAt`, even when its own
  firing is not stored. Grafana outage and rule-edit alerts forwarded via
  Alertmanager are ignored with HTTP `200` and `validation_failed`
  ([Grafana guide](../docs/how-to/detectors/grafana.md)).
