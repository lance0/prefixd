### Upgrade notes

- **[Move the speaker to rustbgpd 0.90.1](../docs/how-to/upgrading.md#move-rustbgpd-to-0901).**
  Compose and CI pin 0.90.1. The minimum stays 0.88.0, and 0.90.0 is still
  accepted. The restart drops BGP sessions, so choose a quiet window and settle
  pending confirmed config changes first. `rbgp prepare-restart` helps only with
  later restarts, because the old version does this stop.
