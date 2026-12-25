### Changed

- **Separate pages for controller and detector operations incidents.** Each POP
  now tracks at most one open `controller` incident (`withdrawal_pending`,
  `speaker_observation`, `reconciliation_failing`) and one open `detector`
  incident (`detector_silent`, `detector_traffic_stale`) independently, so a
  silent detector no longer holds open the single PagerDuty or Opsgenie page
  over a later controller failure. `GET /v1/health/detail` reports
  `operations.incidents` (with `kind`), WebSocket frames add `kind`, webhook
  and pager payloads add `incident_kind`, and the dashboard renders both
  classes across the warning strip, wall display, System page and live toasts.
