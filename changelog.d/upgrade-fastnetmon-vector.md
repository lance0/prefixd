### Upgrade notes

- **[Replace the FastNetMon notify
  script](../docs/how-to/upgrading.md#fastnetmon-vector-selection-after-031).**
  After upgrading the controller, install the new script on every Community
  host; an old one keeps sending the old vectors. More incoming floods are now
  `unknown`: check that a playbook matches it. The shipped one polices all
  traffic to the victim to 1 Mbit/s, and with `reports_end: true` that lasts for
  as long as the attack stays open, up to 6 hours by default.
