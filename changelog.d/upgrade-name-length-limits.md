### Upgrade notes

- **[Shorten a customer ID or POP over 255
  bytes](../docs/how-to/upgrading.md#length-limits-for-customer-ids-and-the-pop).**
  Startup, reload and `--check` now refuse a longer `customer_id` in
  `inventory.yaml` and a longer `pop`. The corroborator route answers `400` when
  its `vector`, `customer_id`, `pop`, `service_id` or `interface` is over 255
  bytes; a very long one failed with `500` before. A `service_id` or `interface` from
  256 to about 2,700 bytes worked before, and `--check` still accepts it in
  `inventory.yaml`.
