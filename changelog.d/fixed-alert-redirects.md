### Fixed

- Alert deliveries follow no redirects and report a 3xx response as a failed
  delivery instead of counting a redirected page as sent. The error says the
  destination answered with a redirect and that the final URL must be
  configured, without naming the configured URL or the `Location` header. See
  the [alerting guide](../docs/how-to/alerting.md#rules-prefixd-enforces).
