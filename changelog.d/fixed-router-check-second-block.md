### Fixed

- `prefixd-router-check` accepts a router that advertises a FlowSpec rule again
  to another neighbor. Before, one such rule made every answer for its address
  family `unknown`.
