### Fixed

- **Saving correlation settings checks the next start.**
  `PUT /v1/config/correlation` now validates webhook adapters against both the
  running settings and the `prefixd.yaml` on disk, as a reload does, so a save
  can't make the next restart fail.
- **`prefixdctl operators create` applies the sign-in password rule.** It
  refuses passwords outside 8 to 256 bytes and no longer trims spaces from a
  typed password. An account created with spaces around a typed password still
  signs in without them.
