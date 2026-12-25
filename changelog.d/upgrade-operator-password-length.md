### Upgrade notes

- **[Check scripts that create accounts](../docs/how-to/upgrading.md#password-length-in-prefixdctl).**
  `prefixdctl operators create` now refuses passwords outside 8 to 256 bytes.
  Existing accounts keep signing in.
