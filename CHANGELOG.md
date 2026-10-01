# Changelog

## 1.2.0 — 2026-10-01

- `lists.ai_crawlers`: `rules.ai_trainers` can follow the public ai.robots.txt list.
  Entries are sorted by purpose (`include`, default training and data crawlers),
  matched as whole User-Agent tokens and discarded when they would hit a browser,
  a search engine or a link preview; `exclude` for names never to take
- `bot-defender update-lists` and a weekly cron line; a failed or suspicious
  download keeps the previous list; changes are logged and shown in the weekly report

## 1.1.1 — 2026-09-24

- weekly report: delivery through an external command (`command =` in mail.conf) besides SMTP

## 1.1.0 — 2026-09-24

- `report --days N` reads rotated logs for multi-day analysis
- `bot-defender weekly`: past-week report (traffic, decisions, WAF audit, CrowdSec, health)
  written to /var/log/bot-defender and mailed via SMTP when mail.conf exists;
  cron every Monday 07:00 installed by install.sh
- `contrib/waf/`: ModSecurity v3 + OWASP CRS installer for the distribution nginx
  (builds the connector for the running version), per-site blocking helper,
  audit-log report, apt hook that disables the WAF instead of breaking nginx
- docs/server-runbook.md: step-by-step procedure for a new server and the weekly review table
- `nginx.legacy_prefix` accepts a list; per-site `access_log` for server blocks without their own log line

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
