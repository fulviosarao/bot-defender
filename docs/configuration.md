# Configuration reference

File: `/etc/bot-defender/config.yml` (override with `BOT_DEFENDER_CONFIG=/path`).
Validate with `bot-defender check`.

## Top level

| Key | Type | Meaning |
|---|---|---|
| `version` | `1` | required |
| `trusted_ips` | list of CIDR | never rate limited, exempt from `scrapers` and `datacenter_browsers`, whitelisted in CrowdSec. Still subject to `bad_bots`, `ai_trainers` and `honeypot`, so `test` can verify those rules from the server itself |
| `rules` | map | see below |
| `rate_limit` | map | default zone and ignored query arguments |
| `logging` | map | decision log |
| `sites` | list | one entry per site |
| `crowdsec` | map | CrowdSec integration |

## rules

Each rule has `action: block | log | off`.

### `bad_bots`, `ai_trainers`, `scrapers`
`patterns`: case-insensitive regular expressions (PCRE) matched against the
User-Agent. No single quotes allowed. `ai_trainers.robots_names` are the exact
names written into `robots.txt`. `scrapers.block_empty_user_agent` (default
true) also matches requests without a User-Agent.

### `datacenter_browsers`
`asns`: autonomous system numbers whose announced prefixes are fetched from
RIPEstat and loaded into an nginx `geo` block. A request is blocked when its IP
is in one of those networks **and** its User-Agent contains `Mozilla/` **and**
matches none of `good_bot_patterns`.

Choosing ASNs: use the hosting/cloud providers you see in `report --asn`
grouped under browser-like User-Agents. Do not add networks used by consumer
VPN services (people browse from them). Adding your own hosting provider is
fine as long as your servers are in `trusted_ips`.

### `honeypot`
`path`: a path nobody legitimate requests. It is added to robots.txt as
`Disallow`, answered with 403, and triggers the CrowdSec scenario
`bot-defender/http-honeypot`. Per site, `honeypot_inject: true` adds an invisible link
(`display:none`, `aria-hidden`, `tabindex=-1`, `rel=nofollow`) before `</body>`
via `sub_filter`. That works for static and FastCGI sites; for proxied
applications the upstream response must not be compressed
(`proxy_set_header Accept-Encoding "";` in the proxy location).

## lists

### `ai_crawlers`
Adds the names published by the [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt)
project (MIT) to `rules.ai_trainers`: same action, same decision name
(`ai-trainer`), same `Disallow: /` in robots.txt.

- `enabled` (default false).
- `include` (default `[training, data]`): which kinds of crawler to take.
  Every entry is sorted by its declared purpose into `training` (model
  training), `data` (scrapers, data providers and resellers), `search` (AI
  search indexes), `assistant` (fetches a page for a user), `agent`, `other`.
- `exclude`: names never taken from the list.
- `url`: another source with the same JSON format.

`bot-defender update-lists` downloads the list, stores it in
`/var/lib/bot-defender/lists/ai_crawlers.json` and applies the configuration
when something changed. `apply` only reads that file. Safeguards: a name is
discarded when it contains unexpected characters, is an ordinary word, or
would match one of the reference User-Agents (current browsers, Googlebot,
Bingbot, Applebot, link previews, uptime monitors, AI reader agents); names are
matched as whole User-Agent tokens; a download that fails, is not the expected
JSON or loses more than half of its entries is ignored and the previous list
stays in use. Names added and removed are printed, appended to
`/var/log/bot-defender/lists.log` and shown in the weekly report. The file also
records what was discarded and why (`skipped`).

## rate_limit

`default.rate` (requests per second per IP) and `default.burst` define the zone
`bd_public`. `ignore_query_args` lists query parameters whose presence
excludes the request from counting (framework prefetches such as Next.js
`?_rsc=`). Trusted IPs and `rate_limit_exempt_paths` are never counted.

`exempt_ips_file` (optional, absolute path): an nginx `geo` file (`1.2.3.4 1;`
per line) whose IPs are not counted by the rate limiter and nothing else: every
other rule still applies to them. The file is kept by a job of yours, for
example one that lists the IPs of staff members who signed in; `apply` creates
it empty when missing, so `nginx -t` passes. The job reloads nginx after a change.

## logging

`file`: decision log path. `mode`: `matched` (only requests that hit a rule),
`all`, `off`. Rotated by the distribution's nginx logrotate rule
(`/var/log/nginx/*.log`).

## sites[]

| Key | Meaning |
|---|---|
| `name` | short identifier; used in file and zone names |
| `domains` | host names served by the block (all of them, including `www`) |
| `policy` | `production`, `prelaunch`, `internal` |
| `rate_limit` | `{rate, burst}` for this site's zone `bd_rl_<name>` |
| `exempt_paths` | regexes anchored at the start of the path; matching requests bypass every rule (webhooks, APIs called by external HTTP clients) |
| `rate_limit_exempt_paths` | regexes; not counted by the rate limiter |
| `robots.mode` | `nginx` (served by nginx from the generated file, overrides whatever the CMS would serve), `file` (written to `robots.root/robots.txt`), `off` |
| `robots.source` | optional path to your own robots.txt used as base; the AI-trainer group and the honeypot line are appended only when missing |
| `honeypot_inject` | insert the invisible link |
| `access_log` | path of the site's normal access log, for server blocks that have no `access_log` line of their own (the snippet then writes both the normal log and the decision log) |

`prelaunch` and `internal` force a `Disallow: /` robots.txt and add
`X-Robots-Tag: noindex, nofollow`. Note that nginx `add_header` in a
`location` block overrides headers set at server level: locations that set
their own headers must repeat it.

## nginx

`legacy_prefix`: emit alias variables and a `<prefix>_public` zone for server
blocks written before bot-defender (see README, *Compatibility*). A string or a
list of prefixes. Empty by default.

## crowdsec

| Key | Meaning |
|---|---|
| `enabled` | install and configure CrowdSec on `apply` |
| `bouncer` | `firewall` (crowdsec-firewall-bouncer, nftables mode) or `none` |
| `ban_duration` | default ban for community scenarios |
| `honeypot_ban` | ban for `bot-defender/http-honeypot` |
| `collections` | hub collections to install |
| `storm` | `count` responses 403/429 within `window_seconds` → ban `storm.ban` |
| `login_guard` | wrong logins → bans that grow with each repeat (see below) |

`login_guard` keys: `enabled` (default false), `paths` (exact login paths,
POST only), `status` (answer to a wrong login, default 401), `attempts`
(default 3) within `window` (default 1h), `bans` (default `[15m, 4h, 87600h]`:
first ban, second ban, every later ban) and `memory` (default `720h`: bans of
the IP counted over this period). The count covers every decision on the IP,
whatever the scenario. CrowdSec keeps expired decisions until it flushes old
alerts: set `db_config.flush.max_age` in `/etc/crowdsec/config.yaml` to at
least `memory`. To clear an IP: `cscli decisions delete -i <ip>`.

Acquisition: `/var/log/nginx/*access*.log` and, when a sshd collection is
listed, the `ssh.service` journal. If the CrowdSec package wizard already
created nginx acquisition in `/etc/crowdsec/acquis.yaml`, the tool does not add
its own (logs must not be read twice).

## Applying changes safely

`apply` backs up every file it replaces, runs `nginx -t`, reloads, then reads
the nginx error log: some changes pass `nginx -t` but are rejected by the
running master (for instance changing the key variable of an existing
`limit_req_zone`). In that case `apply` exits non-zero with the message and
nginx keeps the previous configuration. `apply --restart` does a full restart
instead of a reload.
