### Fixed

- Bounded upstream requests in the dashboard `/api/prefixd/` proxy so a
  controller at a dead or replaced address no longer stalls until TCP retries
  exhaust. The proxy aborts the upstream request when the client disconnects,
  retries idempotent `GET` and `HEAD` requests once on a fresh connection, never
  retries writes (answering `504` or `502` with an unknown-outcome message),
  keeps long controller operations inside route-appropriate bounds (25 s per
  read attempt, 65 s for ordinary writes, 75 s for alert destination tests, and
  300 s for bulk withdrawals), and sets `BUN_CONFIG_DNS_TIME_TO_LIVE_SECONDS=0`
  in the dashboard container image so recreated controller containers are
  re-resolved promptly
  ([deployment guide](../docs/how-to/deployment.md#https-via-nginx-recommended-for-production)).
