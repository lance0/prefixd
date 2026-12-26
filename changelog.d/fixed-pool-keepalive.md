### Fixed

- PostgreSQL now detects abandoned pool sessions after a controller network
  loss in about 25 seconds on idle Linux TCP connections, rather than up to
  two hours. [Deployment limits](../docs/how-to/deployment.md) distinguish
  idle connections, unacknowledged replies and active queries.
