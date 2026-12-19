# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-19

### Added

- Admin UI: a **Controls** view for accessories (switches, sliders, labelled choices, units), the previous
  table remaining as the **Inspector** view. Password fields have a Show toggle, the first-run page has a
  copyable bootstrap command, and pairing happens in a dialog with a live elapsed-time status.

### Changed

- Admin UI: destructive actions ask for confirmation in a dialog instead of the browser's `confirm()`;
  buttons are locked and show a spinner while a request runs; the accessories filter also matches device
  names and values; tables become labelled cards on narrow screens; toasts stay longer, can be dismissed and
  pause on hover; a load error offers a Retry button.

### Fixed

- Admin UI: contrast of input outlines and of the primary button in dark mode, touch target sizes, and the
  16px field font that kept iOS from zooming. The tab bar is now keyboard accessible, pages are no longer
  rebuilt (and the focus lost) on every refresh, and the live indicator is hidden for accounts that do not
  receive events. A newly created API key is brought into view instead of appearing off screen.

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
