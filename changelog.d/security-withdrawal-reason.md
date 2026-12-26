### Security

- **Withdrawn operator names and notes are hidden from Viewers.** Mitigation
  lists, details, IP history, and incident reports now hide operator text in
  `reason` from Viewers after withdrawal;
  [verified automatic reasons](../docs/reference/api.md#route-access) remain
  visible. Diversion lists and details also hide creator names and manual
  withdrawal notes from Viewers. The live feed leaves names and notes out for
  everyone; Operators and Admins see them in the API and dashboard.
