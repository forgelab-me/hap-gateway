# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-19

### Added

- First public release: a headless HomeKit (HAP over IP) controller exposed as an HTTP API. Pair accessories
  with their 8-digit setup code, list their services and characteristics, read and write values, and follow
  changes as server-sent events.
- Admin UI (`/ui/`): network discovery and pairing, live accessory values, accounts and API keys. No build
  step, no external resource.
- Accounts with `admin`, `operator` and `viewer` roles (scrypt-hashed passwords, throttled sign-in), and API
  keys with scopes, optional restriction to some pairings and optional expiry.
- HTTPS from the gateway itself (`HAPGW_TLS_CERT`, `HAPGW_TLS_KEY`), or behind a reverse proxy.
- Container image (`ghcr.io/forgelab-me/hap-gateway`, linux/amd64 and linux/arm64) built from a digest-pinned
  base image and a hash-checked lockfile, running as a non-root user.
