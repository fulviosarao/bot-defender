# Changelog

## 1.0.0 — 2026-09-24

First release. License: MIT with an attribution clause for commercial use.

- nginx rules: bad bots, AI training crawlers, programmatic clients, browser
  User-Agents from datacenter networks (ASN based), honeypot path, per-site
  rate limiting with path and query-argument exemptions
- per-rule `action: block | log | off`, site policies production / prelaunch / internal
- generated robots.txt (served by nginx or written to the docroot)
- decision log with the matching rule
- CrowdSec integration: install, whitelist, honeypot and 403/429-storm scenarios,
  nftables firewall bouncer
- `check`, `apply`, `update-asn`, `test`, `report`, `status`, `unban`, `uninstall`
