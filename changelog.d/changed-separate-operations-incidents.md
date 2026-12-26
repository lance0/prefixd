### Changed

- **Separate controller and detector operations incidents.** Each POP now tracks
  open `controller` and `detector` incidents independently, so a silent detector
  no longer holds open the PagerDuty or Opsgenie page for a later controller
  failure. The dashboard shows both classes in the warning strip, wall display,
  **Settings > System**, and live toasts; see Upgrade notes for API, WebSocket,
  and webhook field changes.
