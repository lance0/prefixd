### Upgrade notes

- **[Check generic webhook field paths](../docs/how-to/upgrading.md#check-webhook-field-paths).**
  Each `fields.*` JSONPath in a generic webhook adapter must select at most one
  value; several matches now get a per-item error instead of silently dropping
  the value. A path that selects two `"unban"` values for `action` used to
  become a ban. An unban still drops several matches for time, size, confidence
  and port paths. Keep `[*]` in `root_path`.
