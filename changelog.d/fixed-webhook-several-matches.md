### Fixed

- **Refuse several values from a generic webhook field path.** Every
  `fields.*` JSONPath and each `computed` path must select at most one value.
  Several matches now produce a `validation_failed` mapping error instead of
  being dropped; an `action` path selecting two `"unban"` values could default
  to `ban` and create or extend a rule. Missing and null keep their existing
  meanings, and an unban still reaches its rules when a time, size, confidence
  or port path selects several values.
