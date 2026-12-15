# bot-defender

Configurable defense against scrapers, AI training crawlers, headless browsers and
abusive clients, for servers running **nginx** on Debian/Ubuntu. One YAML file
describes the policy; the tool renders it into nginx maps, per-site snippets,
`robots.txt` files and CrowdSec rules, checks the result and reloads.

It is an **orchestrator on top of existing components**, not a new detection
engine. Detection with a memory (reputation, bans, community blocklists) is
delegated to [CrowdSec](https://www.crowdsec.net/). Everything nginx can decide
from a single request (User-Agent, source network, path, request rate) is
rendered as plain nginx configuration you can read.

```
git clone https://github.com/fulviosarao/bot-defender.git
cd bot-defender && sudo ./install.sh
sudo nano /etc/bot-defender/config.yml      # trusted_ips, sites
sudo bot-defender check
sudo bot-defender apply
# add one line to each server block, then:
sudo bot-defender test
```

## What it blocks

| Layer | Who | How |
|---|---|---|
| `bad_bots` | SEO scrapers (Ahrefs, Semrush, MJ12…), headless browsers, generic crawlers | User-Agent match → 403 |
| `ai_trainers` | Crawlers that copy the web to train models (GPTBot, CCBot, Bytespider, Amazonbot…) | User-Agent match → 403, plus `Disallow: /` in robots.txt. AI *reader* agents that fetch a page for a user stay allowed |
| `scrapers` | Programmatic clients: empty User-Agent, python, curl, wget, Go, Java… | User-Agent match → 403; trusted IPs exempt |
| `datacenter_browsers` | Requests that claim to be Chrome or Safari but come from Hetzner, AWS, Google Cloud, DigitalOcean… | source network (by ASN) + browser-like User-Agent → 403. Search engines, link previews and monitors are recognised and never treated as browsers |
| `honeypot` | Crawlers that ignore robots.txt | hidden path forbidden in robots.txt, optional invisible link in pages → 403 and a 24h CrowdSec ban |
| rate limit | Bursts from one IP | `limit_req` per site, with exemptions for paths and query arguments |
| CrowdSec | Scanners, brute force, known bad IPs, repeated 403/429 | log analysis + community blocklist → firewall ban (nftables) for every port |

Every rule has an `action`: `block`, `log` (serve the request but record it) or
`off`. With `lists.ai_crawlers` enabled, `ai_trainers` also follows the public
[ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) list, refreshed
every week and filtered so that browsers, search engines and link previews can
never be hit. New servers can run in `log` mode for a few days, then switch.

Site policies: `production` (rules above), `prelaunch` (adds `noindex` and a
`Disallow: /` robots.txt), `internal` (every self-declared bot gets 403).

## What it does not do

It does not stop a bot that drives a real browser from a residential IP. That
needs a JavaScript challenge or a CDN with bot management, and is out of scope.
It also cannot see the real client IP behind a CDN or proxy unless nginx is
configured with the `realip` module.

## Requirements

- Debian/Ubuntu, nginx (with `http_geo` and `http_sub` modules, standard in
  distribution packages), python3 with PyYAML (installed by `install.sh`)
- root access
- Optional: CrowdSec (installed by `apply` when `crowdsec.enabled: true`), `whois`
  for the `--asn` option of `report`

## Install

```
sudo ./install.sh
```

Copies the tool to `/opt/bot-defender`, links `/usr/local/bin/bot-defender`,
creates `/etc/bot-defender/config.yml` from `config.example.yml` if missing, and
installs a weekly cron that refreshes the datacenter network list.

## Configure

Edit `/etc/bot-defender/config.yml`. The example file documents every key;
see [docs/configuration.md](docs/configuration.md) for details. The two things
you must set:

1. `trusted_ips`: the server's own public IPv4 **and IPv6** (cron jobs and
   internal scripts use curl and would otherwise be blocked as scrapers).
2. `sites`: one entry per site with its domains and policy.

Then:

```
sudo bot-defender check     # validates and lists what apply would write
sudo bot-defender apply     # writes, nginx -t, reload, CrowdSec setup
```

`apply` writes:

- `/etc/nginx/conf.d/bot-defender.conf` — maps, geo lists, rate-limit zones (http context)
- `/etc/nginx/bot-defender/sites/<site>.conf` — one snippet per site (server context)
- `/etc/nginx/bot-defender/robots/<site>.txt` — generated robots.txt
- `/etc/nginx/bot-defender/datacenter-cidrs.conf` — networks of the configured ASNs
- CrowdSec parsers, scenarios, profiles and acquisition files when enabled

Previous versions of every replaced file are kept under `/var/backups/bot-defender/`.

### Wire each site

Add one line inside the `server { }` block of each configured site:

```nginx
server {
    listen 443 ssl http2;
    server_name example.com www.example.com;
    access_log /var/log/nginx/example.com.access.log;
    include /etc/nginx/bot-defender/sites/example.conf;
    ...
}
```

The block must define its own `access_log` (the snippet adds a second, filtered
log for decisions; without an explicit one, nginx would stop writing the default
`access.log` for that site). `apply` and `check` warn about both cases.

Reload nginx and run the checks:

```
sudo nginx -t && sudo systemctl reload nginx
sudo bot-defender test
```

`test` sends requests to 127.0.0.1 with the right `Host`, so it works before DNS
points to the server. Scraper and datacenter rules cannot be verified from the
server itself (its IP is trusted); the output prints the curl commands to run
from another machine.

## Operate

```
bot-defender report [--date yesterday|today|YYYY-MM-DD] [--days N] [--asn] [--top N]
bot-defender weekly              # past week: traffic, WAF, CrowdSec; mailed if mail.conf exists
bot-defender status          # decisions in the last 24h, active CrowdSec bans
bot-defender unban <ip>
bot-defender update-asn      # refresh datacenter networks (weekly cron does this)
bot-defender update-lists    # refresh the public AI crawler list (weekly cron does this)
bot-defender uninstall
```

`report` is the feedback loop: it shows the top IPs and User-Agents, which
self-declared bots were served, browser-like traffic grouped by network, and
what each rule caught. When you see a new crawler, add a pattern to the config,
run `apply`, commit the config in your own private repository, pull it on the
other servers. That is the "learning" in this tool: explicit and reviewable.

### Weekly report

`install.sh` schedules `bot-defender weekly` every Monday at 07:00. The report
covers traffic and decisions of the past 7 days, the WAF audit log when the
WAF is installed, CrowdSec alerts and bans, and a short health check, and ends
with the questions to answer before changing the config. It is written to
`/var/log/bot-defender/` and mailed when `/etc/bot-defender/mail.conf` exists
(format in `config.example.yml`). [docs/server-runbook.md](docs/server-runbook.md)
has the decision table for the review.

### WAF (optional)

`contrib/waf/install-modsecurity-nginx.sh` installs ModSecurity v3 with the
OWASP Core Rule Set for the distribution nginx, building the connector module
for the exact nginx version. Every site starts in DetectionOnly (audit log,
nothing blocked); `contrib/waf/enable-blocking.sh <site> [excluded paths]`
switches one site to blocking. An apt hook disables the WAF, instead of
leaving nginx down, if a future nginx upgrade breaks the module.
`contrib/waf/waf-report.sh [days]` summarises the audit log. Bot Defender and
a WAF are complementary: one decides who gets in, the other checks what they ask for.

### Decision log

`/var/log/nginx/bot-defender.log`, one line per request that hit a rule:

```
2026-09-24T08:52:03+02:00 203.0.113.7 decision=bad-bot status=403 host=example.com "GET / HTTP/2.0" "Mozilla/5.0 (compatible; AhrefsBot/7.0; ...)"
```

`decision` is one of `exempt`, `honeypot`, `bad-bot`, `ai-trainer`, `trusted`,
`scraper`, `dc-browser`, `any-bot`, `ok`. In `log` mode the status shows what
the client actually received, so you can measure a rule before enforcing it.

### CrowdSec

With `crowdsec.enabled: true`, `apply` installs CrowdSec and the nftables
firewall bouncer, the collections listed in the config, a whitelist of your
trusted IPs, and two local scenarios:

- `bot-defender/http-honeypot`: one request to the honeypot path → ban (`honeypot_ban`)
- `bot-defender/http-storm`: N responses 403/429 to one IP within the window → ban (`storm.ban`)
- `bot-defender/http-login-bf` (with `login_guard.enabled`): wrong logins → bans that grow
  with each repeat (`login_guard.bans`)

Bans are enforced in dedicated nftables tables (`crowdsec`, `crowdsec6`), so they
do not interfere with iptables rules or `iptables-persistent`. If fail2ban runs an
nginx jail on the same server, disable it: CrowdSec replaces it.

## Compatibility with hand-written rules

If your server blocks already use hand-written maps with another prefix
(for example `if ($acme_bad_bot) { return 403; }` and `limit_req zone=acme_public`),
set `nginx.legacy_prefix: acme` and bot-defender emits aliases for
`$acme_is_bot`, `$acme_bad_bot`, `$acme_ai_trainer`, `$acme_scraper_ua`,
`$acme_local_ip` and the zone `acme_public`, so those blocks keep working while
you migrate them to the per-site include.

## Layout

```
bin/bot-defender       CLI
lib/render.py          config.yml -> nginx, robots.txt, CrowdSec files
lib/update_asn.py      ASN -> CIDR list (RIPEstat), cached under /var/lib/bot-defender
lib/update_lists.py    public AI crawler list -> cached names merged into ai_trainers
lib/report.sh          traffic report
lib/test.sh            request-level checks
lib/weekly.sh          weekly report (+ mail)
contrib/waf/           ModSecurity + OWASP CRS installer, per-site blocking, audit report
config.example.yml     documented configuration
docs/                  configuration reference, how it works, server runbook
```

## License

Free software under the MIT License with one addition: if you use it in a paid
product or service, credit *Bot Defender by Fulvio Sarao — https://sarao.it/bot-defender/*
somewhere your customers can see it. Personal and non-commercial use only
requires keeping the copyright notice. See [LICENSE](LICENSE).
