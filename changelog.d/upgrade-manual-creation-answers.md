### Upgrade notes

- **[Changed answers when creating mitigations by
  hand](../docs/how-to/upgrading.md#changed-answers-when-creating-mitigations-by-hand).**
  A manual creation whose database COMMIT got no reply answers `503`
  `creation_unknown` instead of `500` `internal_error`. The mitigation may exist:
  look for it before you retry. A manual blackhole with an unknown field is refused
  with `400` instead of ignoring the field.
