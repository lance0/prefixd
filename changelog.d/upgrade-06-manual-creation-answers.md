### Upgrade notes

- **[Update scripts that create mitigations by
  hand](../docs/how-to/upgrading.md#changed-answers-when-creating-mitigations-by-hand).**
  When a database COMMIT gets no reply on manual mitigation, VPN, or
  upstream-change routes, prefixd now returns `503` `creation_unknown` instead
  of `500` `internal_error`; check whether the rule exists before retrying.
  `POST /v1/mitigations` with `"action": "blackhole"` now refuses unknown
  fields with `400`.
