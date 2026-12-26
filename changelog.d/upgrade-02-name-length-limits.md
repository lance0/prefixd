### Upgrade notes

- **[Shorten any `customer_id` or `pop` over 255 UTF-8
  bytes](../docs/how-to/upgrading.md#length-limits-for-customer-ids-and-the-pop).**
  Startup, reload, and `prefixd --check` now refuse longer values; run the new
  `--check` first, and do not rename `pop` in place. The corroborator route now
  returns `400` instead of `500` when `vector`, `customer_id`, `pop`,
  `service_id`, or `interface` exceeds 255 bytes.
