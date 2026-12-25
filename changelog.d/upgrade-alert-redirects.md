### Upgrade notes

- Alert deliveries no longer follow redirects. After upgrading, press **Send
  test message** for every destination. If one reports a redirect, enter its
  final URL. Some receivers, such as a Google Apps Script web app, accept the
  POST and then answer 302 to a one-time URL. Do not configure that URL; put a
  relay that answers 2xx in front of it. See the
  [alerting guide](../docs/how-to/alerting.md#send-a-test-alert).
