# How it works

Every request is classified by nginx with `map` and `geo` blocks evaluated at
request time; nothing runs outside nginx for the decision itself.

```
User-Agent ──► $bd_bad_bot, $bd_ai_trainer, $bd_scraper_raw, $bd_browser_ua, $bd_is_bot
client IP  ──► $bd_trusted (trusted_ips), $bd_dc_ip (datacenter networks)
$host+$uri ──► $bd_site_policy, $bd_exempt, $bd_rl_path_exempt, $bd_honeypot
```

These feed one `map` that produces `$bd_decision`, evaluating the rules in
this fixed order (first match wins):

1. `exempt` — path listed in the site's `exempt_paths`
2. `honeypot` — request to the trap path
3. `bad-bot`
4. `ai-trainer`
5. `trusted` — trusted IP: stops here, nothing below applies
6. `scraper` — programmatic client
7. `dc-browser` — browser-like User-Agent from a datacenter network
8. `any-bot` — only for sites with policy `internal`
9. `ok`

A second map, `$bd_block`, turns decisions of rules configured with
`action: block` into 1. The per-site snippet then does:

```nginx
if ($bd_block) { return 403; }
limit_req zone=bd_rl_<site> burst=<n> nodelay;
access_log /var/log/nginx/bot-defender.log bd_decision if=$bd_log_it;
```

Rate limiting uses `$bd_rl_key`, which is the client address, or an empty
string (= not counted) for trusted IPs, exempt paths and ignored query
arguments.

## Datacenter networks

`update_asn.py` asks RIPEstat for the announced prefixes of each ASN, caches
them per ASN under `/var/lib/bot-defender/asn/` (a failed fetch falls back
to the cache), deduplicates and writes `datacenter-cidrs.conf` as `geo` entries.
A weekly cron refreshes the list; `nginx -t` gates the reload.

## Honeypot

The path is forbidden in robots.txt, so polite crawlers never request it. The
optional `sub_filter` adds a link no browser shows and no screen reader reads.
A request to it gets 403 from nginx and appears in the site's access log, where
the CrowdSec scenario `bot-defender/http-honeypot` bans the IP.

## CrowdSec

CrowdSec parses the nginx access logs (community parsers), runs the community
scenarios (probing, CVE attempts, crawling of non-static resources, bad user
agents...), the two local scenarios of this tool, and pulls the community
blocklist. Decisions are pushed to `crowdsec-firewall-bouncer`, which drops
banned addresses in its own nftables tables (`crowdsec`, `crowdsec6`). Trusted
IPs are whitelisted by a parser, so they are never banned.

## Why not block every bot from a datacenter?

Search engines, link previews (WhatsApp, Slack, LinkedIn), uptime monitors and
AI reader agents all run in datacenters. They identify themselves in the
User-Agent, so `good_bot_patterns` excludes them from the "browser" class. The
rule only targets clients that pretend to be a person while running on a
server, which is the signature of headless-browser scrapers.
