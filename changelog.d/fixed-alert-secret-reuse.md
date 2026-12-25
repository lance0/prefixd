### Fixed

- **Resolve kept alert secrets by saved position instead of guessing.** Editing
  a Slack channel or changing an OpsGenie region, PagerDuty events URL,
  Telegram chat ID or Generic URL while keeping `"***"` could match another
  saved destination, blame an untouched card or overwrite a saved secret.
  `GET /v1/config/alerting` now returns each destination's 0-based
  `saved_index` and `PUT /v1/config/alerting` resolves `"***"` secrets and kept
  `*_env` bindings solely from that position (same type, used at most once,
  target-change checks preserved; only Slack's legacy `channel` may change with
  a kept secret). The dashboard sends `saved_index` back and marks cards that
  need secret re-entry when saved alerts change under an open draft. See
  [alerting configuration](../docs/reference/api.md#update-alerting-config).
