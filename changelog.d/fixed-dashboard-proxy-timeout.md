### Fixed

- After a controller container was recreated with a new IP address, the first
  request through the dashboard proxy could hang for 20 seconds to several
  minutes while the dashboard kept trying the old address. The proxy now bounds
  how long it waits for response headers, stops the controller request when the
  browser disconnects, retries safe reads once on a new connection without
  repeating writes, and re-resolves the controller address promptly
  ([deployment guide](../docs/how-to/deployment.md#https-via-nginx-recommended-for-production)).
