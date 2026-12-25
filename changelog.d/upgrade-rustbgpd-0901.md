### Upgrade notes

- **[Move the speaker to rustbgpd 0.90.1](../docs/how-to/upgrading.md#move-rustbgpd-to-0901).** Compose and CI pin 0.90.1; minimum 0.88.0, 0.90.0 accepted.
  Before upgrading, settle pending confirmed config changes, remove leftover kernel blackholes from 0.88.0, and move traffic off plain Graceful Restart neighbors.
  The old version does the stop, so `rbgp prepare-restart` helps later restarts.
