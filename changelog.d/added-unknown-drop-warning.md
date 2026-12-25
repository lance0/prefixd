### Added

- Startup, reload, `prefixd --check` and playbook saves warn about an enforced
  `vector: unknown` playbook with a `discard` or `blackhole` step, which takes a
  whole address offline on a report that nothing could classify. Use `police`
  instead. The playbook still loads and its rules don't change. See the
  [configuration reference](../docs/reference/configuration.md#playbooks-that-can-never-be-selected).
