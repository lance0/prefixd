### Fixed

- PostgreSQL now detects abandoned pool sessions after a controller network
  loss in about 25 seconds on idle Linux TCP connections, rather than up to
  two hours. [Deployment limits](../docs/how-to/deployment.md) distinguish
  idle connections, unacknowledged replies and active queries.
  The same limit now covers the connection that holds the controller lock, so
  a standby no longer waits up to about 15 minutes when the network fails just
  as PostgreSQL answers.
