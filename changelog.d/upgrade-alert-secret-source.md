### Upgrade notes

- **[Send `saved_index` when keeping alert secrets via `PUT /v1/config/alerting`](../docs/how-to/upgrading.md#alerting-api-secret-merge-saved_index).**
  `GET /v1/config/alerting` now returns a 0-based `saved_index` on every
  destination, and `PUT /v1/config/alerting` refuses `"***"` secrets or kept
  `*_env` keys without a valid unused `saved_index` instead of matching by
  channel, region, URL or uniqueness. Upgrade the dashboard with the controller
  and update any hand-built script that submits `"***"` without `saved_index`.
  `saved_index` is API-only and is refused in `alerting.yaml`.
