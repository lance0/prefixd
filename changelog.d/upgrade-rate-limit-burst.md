### Upgrade notes

- **[Check `http.rate_limit.burst`](../docs/how-to/upgrading.md#rate-limit-burst-minimum).**
  `http.rate_limit.burst: 0` is now refused at startup and by `prefixd --check`
  instead of returning `429` to every rate-limited request. Raise `burst` to at
  least `1` (default `500`) before upgrading.
