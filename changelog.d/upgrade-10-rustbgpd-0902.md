### Upgrade notes

- **[Move the speaker to rustbgpd
  0.90.2](../docs/how-to/upgrading.md#move-rustbgpd-to-0902).** Compose and CI
  now pin 0.90.2; the minimum stays 0.88.0, and 0.90.0 and 0.90.1 remain
  accepted. Restarting the speaker drops BGP sessions, so pick a quiet window
  and settle pending confirmed config changes first. `rbgp prepare-restart`
  helps only on later restarts, because the old binary performs this stop.
