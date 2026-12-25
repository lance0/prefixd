### Fixed

- **`prefixd_http_in_flight_requests` falls again when a client disconnects.**
  A request that was canceled before its answer kept the gauge raised until the
  next restart. Such requests now also count in `prefixd_http_requests_total`
  and `prefixd_http_request_duration_seconds` with `status_class="canceled"`. See
  [HTTP request series](../docs/reference/api.md#http-request-series).
