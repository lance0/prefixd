### Fixed

- **Refuse an IPv6 safelist length with a leading zero.** The API,
  `prefixd --check`, startup, reload and configured safelist imports now refuse
  spellings such as `2001:db8::/032` that the `ipnet` parser accepted but
  PostgreSQL cannot cast to `inet`, which made every safelist overlap check fail
  until the row was deleted. Existing stored rows remain removable by their
  exact text through the API, dashboard and `prefixdctl`.
