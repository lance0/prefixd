### Added

- prefixd records the customer of every ban at its first report, also when the
  report gets no rule. For an [attack that one of your own addresses
  sent](../docs/reference/api.md#outgoing-reports) it keeps both outgoing rates,
  also during an automation pause, and the documented cleanup keeps it for 90
  days. Attacks reported before the upgrade are not in the record.
  [`GET /v1/reports/outgoing`](../docs/reference/api.md#list-addresses-that-sent-attacks)
  lists these addresses with their customer, how often they sent attacks and the
  highest rates, so that you can tell the customer. prefixd contacts nobody.
