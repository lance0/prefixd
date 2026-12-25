### Fixed

- **Saving correlation settings checks the next start.**
  `PUT /v1/config/correlation` now validates webhook adapters against both the
  running settings and the `prefixd.yaml` on disk, as a reload does, so a save
  can't make the next restart fail.
- **`prefixdctl operators create` applies the API's password rule.** It refuses
  passwords outside 8 to 256 bytes and keeps spaces around a typed password,
  which are then part of it. Earlier versions dropped them, so accounts created
  that way still sign in without the spaces.
