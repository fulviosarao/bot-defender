# Changelog

## 1.3.0 — 2026-12-15

- `crowdsec.login_guard`: scenario `bot-defender/http-login-bf` for wrong logins (POST answered
  401 on the listed paths) and a profile whose ban grows with each repeat: 15 minutes,
  4 hours, then 10 years by default. The count covers the IP's decisions over `memory`
- `rate_limit.exempt_ips_file`: nginx geo file of IPs the rate limiter does not count,
  kept by an external job (e.g. staff who signed in). `apply` creates it empty when missing
- `apply` removes the login scenario when `login_guard` is switched off

## 1.2.1 — 2026-10-03

- WAF: the audit log moves to `/var/log/modsecurity/audit.log`. Under `/var/log/nginx` it was
  matched by the distribution's nginx logrotate rule as well as by its own, and logrotate
  failed every night with "duplicate log entry". Re-running the installer migrates an
  existing install; `waf-report.sh` and the weekly report read both paths meanwhile
- WAF: the audit log is rotated with an nginx reload. libmodsecurity does not reopen
  the file on USR1 and kept writing to the rotated one until the next reload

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
