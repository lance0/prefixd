### Changed

- **A rule added in the dashboard lasts 30 minutes by default instead of 5.** The
  **Add rule** and **Custom rule** forms start lower only where the site's limits
  are lower, and no longer take the TTL of a playbook, which was 2 minutes for most
  shipped ones. They show the clock time when the rule ends and say that nothing
  extends it while the detector stays quiet. The API and `prefixdctl` are
  unchanged: each request
  [names its TTL](../docs/cookbook/manual-mitigation.md#3-create-the-mitigation).
- The dashboard's withdrawal dialogs say when a new report can add a rule for the
  address again, and how to
  [prevent it](../docs/cookbook/manual-mitigation.md#5-withdraw-with-a-reason).
