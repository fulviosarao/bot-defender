# Server runbook

Step-by-step procedure to bring a Debian/Ubuntu server with nginx under
bot-defender, the optional WAF, and the weekly report. Written for an operator
or an automation agent working on the server as root. Each step says what to
check before moving on. Nothing here changes application code.

## 0. Before you start — collect the facts

Record the answers; they go into `config.yml`.

1. Public IPs of the server, IPv4 **and** IPv6: `curl -4 ifconfig.me; curl -6 ifconfig.me`.
2. Every site served by nginx: `grep -h server_name /etc/nginx/sites-enabled/* | sort -u`.
   For each one decide: production / prelaunch / internal; paths called by
   external HTTP clients (webhooks, APIs, cron from other servers); whether the
   application serves its own robots.txt that must be kept as base.
3. Whether nginx sits behind a CDN or proxy (then the `realip` module must be
   configured first, or every rule will see the proxy's IP).
4. Firewall in use (`iptables -V`, `nft list tables`), fail2ban jails (`fail2ban-client status`).
5. Free disk and RAM (`df -h /`, `free -m`): CrowdSec needs ~150 MB RAM, the WAF ~50 MB per worker.

## 1. Install bot-defender

```
cd /opt && git clone https://github.com/fulviosarao/bot-defender.git bot-defender-src
cd bot-defender-src && ./install.sh
```

Then edit `/etc/bot-defender/config.yml`:

- `trusted_ips`: the IPs from step 0.1 plus 127.0.0.1/32 and ::1/128.
- `sites`: one entry per site from step 0.2, with `exempt_paths` for the
  external-client paths.
- On a server that already has hand-written `if ($xxx_bad_bot)` rules, set
  `nginx.legacy_prefix` to that prefix (a list if several are in use). Existing
  hand-written `map` and `limit_req_zone` definitions with the same variable or
  zone names must be removed from conf.d, otherwise nginx reports duplicates;
  zones with other names (site_limit, api_limit...) can stay.
- **First week on a new server**: set `action: log` on `datacenter_browsers`
  and `scrapers`. Leave `bad_bots`, `ai_trainers` and `honeypot` on `block`.
- `crowdsec.enabled: true` unless the server already runs another IP-ban system
  you want to keep.

Check: `bot-defender check` prints "Config OK" and no warning you do not understand.

## 2. Apply and wire the sites

```
bot-defender apply
```

Add to the `server { }` block of each configured site (the HTTPS one, not the
redirect block):

```
include /etc/nginx/bot-defender/sites/<site>.conf;
```

The block must have its own `access_log` line, or the site entry in `config.yml`
must set `access_log: /var/log/nginx/access.log` (or the path you prefer): the
snippet then writes the normal log itself. Then `nginx -t && systemctl reload nginx`.

Check: `bot-defender test` passes for every site. From a machine outside the
trusted IPs: `curl -sI -A 'python-requests/2.31' https://<site>/ | head -1`
returns 403 (or 200 while `scrapers` is in log mode).

If fail2ban had an nginx jail, disable it: CrowdSec replaces it.

## 3. WAF (optional, recommended for sites with forms, logins or a CMS)

Only for nginx from the distribution packages or an official nginx.org build.
On a custom build with third-party modules (brotli, headers-more, ...) or a
version not on nginx.org, skip this step and report it: the connector must be
compiled against the exact same source and flags, and a mismatch takes nginx
down at the next restart.

```
/opt/bot-defender-src/contrib/waf/install-modsecurity-nginx.sh
```

This leaves every site in DetectionOnly: nothing is blocked, suspicious requests
are written to `/var/log/nginx/modsec_audit.log`. After at least one week,
read `contrib/waf/waf-report.sh 7`; if the "review for false positives" list
contains only attacks, enable blocking per site, excluding admin panels and
APIs that receive free text or JSON:

```
/opt/bot-defender-src/contrib/waf/enable-blocking.sh <site> /wp-admin/ /wp-json/ /webhook/
```

and add the printed `include` line to that server block. For WordPress also
set `SecAction "id:900130,phase:1,pass,nolog,setvar:tx.crs_exclusions_wordpress=1"`
in the site's rules file before `SecRuleEngine On`.

Check: an attack such as `curl -sk "https://<site>/?q=<script>alert(1)</script>"`
returns 403 on blocking sites, a normal page and the admin login still work.

## 4. Weekly report

`install.sh` installs a cron entry that runs `bot-defender weekly` every Monday
at 07:00 and writes `/var/log/bot-defender/weekly-<date>.txt`. To receive it by
mail, create `/etc/bot-defender/mail.conf`:

```
[mail]
host = smtp.example.com
port = 587
tls = starttls        ; or ssl
user = reports@example.com
password = ...
from = reports@example.com
to = you@example.com
hostname = server-name
```

If the server already has a working sender (a site's mail script, sendmail),
use `command = <program> <recipient>` instead of the SMTP keys: the program gets
the subject as first argument and the report on stdin.

Check: `bot-defender weekly` runs without errors and the mail arrives.

## 5. Hand-over

Leave in the ticket or note:

- the config file (it is the whole policy), the list of includes added to vhosts
- which rules are in `log` mode and the date to switch them to `block`
- WAF: which sites block, which are still in detection, exclusions added
- the fail2ban jails disabled, if any

## Weekly review — what to decide from the report

| Section of the report | Question | Action |
|---|---|---|
| Self-declared bots that were served | new crawler you do not want? | add its name to `bad_bots` or `ai_trainers`, `apply` |
| Browser-like User-Agents by network | bursts from one hosting network? | look up the ASN (`whois -h whois.cymru.com " -v <ip>"`), add it to `datacenter_browsers.asns`, `update-asn` |
| bot-defender decisions | a rule in `log` mode with many hits and no legitimate traffic? | switch it to `block` |
| bot-defender decisions | your own tools or a partner's client caught as `scraper`? | add the IP to `trusted_ips` or the path to `exempt_paths` |
| WAF, requests to review | your forms, editors, APIs listed? | exclude the path in the site's rules file, or set `tx.crs_exclusions_*` for the CMS |
| WAF, rule counts on detection-only sites | only attacks for two weeks? | `enable-blocking.sh` for that site |
| CrowdSec bans | a customer or your own IP banned? | `bot-defender unban <ip>`, then add it to `trusted_ips` |
| Health | WAF disabled warning? | re-run the WAF installer (rebuilds the module for the new nginx) |

Commit `config.yml` changes to your private configuration repository so every
server can pull the same policy.
