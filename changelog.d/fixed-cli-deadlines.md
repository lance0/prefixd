### Fixed
- `prefixdctl` now gives every request a deadline: 15 seconds for reads and 180 seconds for changes, so a silent controller or proxy no longer hangs it. Timed-out changes report an unknown outcome and the command to check, and bulk `mitigations withdraw` still prints its withdrawn, unknown and not sent counts.
