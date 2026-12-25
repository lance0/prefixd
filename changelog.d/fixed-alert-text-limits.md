### Fixed

- Alert text is cut on a character boundary to each destination's documented
  limit. Opsgenie messages stay within 130 characters with the full message in
  the description, PagerDuty summaries stay within 1,024 characters with the
  full message in `custom_details.report` when shortened, and Slack, Discord
  and Telegram text fit their limits. See the
  [alerting guide](../docs/how-to/alerting.md#what-alerts-look-like).
