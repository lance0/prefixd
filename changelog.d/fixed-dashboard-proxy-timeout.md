### Fixed

- **Dashboard proxy recovers promptly after controller container recreation.**
  Requests no longer hang trying a recreated controller's old IP address: the
  proxy bounds header waits, aborts upstream calls on browser disconnect,
  retries safe reads once on a new connection without repeating writes, and
  re-resolves DNS immediately
  ([deployment guide](../docs/how-to/deployment.md#https-via-nginx-recommended-for-production)).
