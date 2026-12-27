### Fixed
- `prefixdctl` changes that cannot connect to the controller now say `cannot reach the controller, nothing was sent` instead of reporting an unknown outcome, and bulk `mitigations withdraw` marks rules from a batch that could not connect as not sent. A redirect before a later connection failure or a timeout after connecting still reports an unknown outcome.
