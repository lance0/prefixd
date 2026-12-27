### Fixed

- **`prefixdctl` no longer hangs on a controller or proxy that does not answer.**
  Reads stop after 15 seconds and changes after 180. A change that timed out
  reports an unknown outcome with the command to check, and a bulk withdrawal
  still prints its counts ([deadlines](../docs/reference/cli.md#request-deadlines)).
- A `prefixdctl` change that cannot connect says `cannot reach the controller,
  nothing was sent` instead of an unknown outcome. A bulk withdrawal counts those
  rules as not sent.
