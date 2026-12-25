### Upgrade notes

- **[Replace the FastNetMon notify
  script](../docs/how-to/upgrading.md#fastnetmon-vector-selection-after-031).**
  After upgrading the controller, install the new script on every Community
  host; an old one keeps sending the old vectors. More incoming floods are now
  `unknown`: check that a playbook matches it and that its rate suits a rule
  for all traffic to the victim.
