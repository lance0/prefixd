### Added

- **Warn on `vector: unknown` playbooks that drop an address.** Startup, reload,
  `prefixd --check`, and playbook saves (including `check_only`) warn when an
  enforced `vector: unknown` playbook's first step is `blackhole`, or `discard`
  without `require_top_ports: true`. Use `police` instead; the playbook still
  loads unchanged
  ([configuration reference](../docs/reference/configuration.md#playbooks-that-can-never-be-selected)).
