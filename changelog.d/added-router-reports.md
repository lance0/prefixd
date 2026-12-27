### Added

- The rule page and `GET /v1/mitigations/{id}` can show what Junos routers report about
  a rule, such as "edge-1 reports a matching rule". This is not proof that traffic is
  dropped. An optional container reads the routers; the controller gets no router login.
  See [setup](../docs/how-to/juniper.md#show-the-router-reports-on-the-rule-page).
