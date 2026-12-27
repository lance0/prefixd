### Fixed

- HTTP and HTTPS startup logs report the address the controller bound,
  including the assigned port when the configured port is zero. A failed
  HTTPS bind no longer logs that the server is starting.
