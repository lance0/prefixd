### Changed

- **Compose, CI, labs and fixtures pin rustbgpd 0.90.4.** The minimum stays
  0.88.0, qualified releases are 0.88.0, 0.90.3 and 0.90.4, and 0.90.0 to
  0.90.2 stay accepted. 0.90.4 fixes a case where a slow-reading client
  receiving its first table in pages could keep a withdrawn FlowSpec rule
  while other routes kept changing. See
  [Move rustbgpd to 0.90.4](../docs/how-to/upgrading.md#move-rustbgpd-to-0904).
