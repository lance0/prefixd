### Added

- **Track and report customer outgoing attacks.** prefixd now records the
  customer on every ban report and keeps both outgoing rates for
  [attacks sent by owned addresses](../docs/reference/api.md#outgoing-reports)
  (including during pauses; 90-day retention in the documented cleanup;
  pre-upgrade attacks are not recorded).
  [`GET /v1/reports/outgoing`](../docs/reference/api.md#list-addresses-that-sent-attacks)
  and **History > Outgoing attacks** provide customer text and a CSV to
  [pass on](../docs/how-to/outgoing-attacks.md); prefixd contacts nobody.
