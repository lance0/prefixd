### Changed

- `prefixdctl update verify` uses the pinned cosign 3.1.6 Docker image when
  cosign is absent from `PATH`. Cache the image before verifying offline.
