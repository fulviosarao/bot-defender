#!/usr/bin/env python3
"""bot-defender — renders nginx, robots.txt and CrowdSec files from config.yml.

Usage: render.py <config.yml> <output-root>
Writes everything under <output-root> mirroring the final filesystem layout,
so the shell wrapper can diff, back up and move files atomically.
"""
import json
import os
import re
import sys

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("python3-yaml is required (apt install python3-yaml)")

from update_lists import AI_URL, KINDS, STATE, selected, token_regex

NGINX_DIR = "/etc/nginx/bot-defender"
CIDR_FILE = f"{NGINX_DIR}/datacenter-cidrs.conf"
HTTP_CONF = "/etc/nginx/conf.d/bot-defender.conf"
CROWDSEC_DIR = "/etc/crowdsec"

ACTIONS = ("block", "log", "off")
POLICIES = ("production", "prelaunch", "internal")


def die(msg):
    sys.exit(f"config error: {msg}")


def slug(name):
    s = re.sub(r"[^a-z0-9_]", "_", str(name).lower())
    if not s:
        die("site name must contain letters or digits")
    return s


def q(pattern):
    """Quote a regex for an nginx map key (case-insensitive)."""
    if "'" in pattern:
        die(f"pattern may not contain a single quote: {pattern}")
    return f"'~*{pattern}'"


def load(path):
    with open(path) as fh:
        cfg = yaml.safe_load(fh) or {}
    if cfg.get("version") != 1:
        die("version: 1 is required")
    cfg.setdefault("trusted_ips", [])
    rules = cfg.setdefault("rules", {})
    for key in ("bad_bots", "ai_trainers", "scrapers", "datacenter_browsers", "honeypot"):
        r = rules.setdefault(key, {})
        r.setdefault("action", "off")
        if r["action"] not in ACTIONS:
            die(f"rules.{key}.action must be one of {ACTIONS}")
        r.setdefault("patterns", [])
    rules["ai_trainers"].setdefault("robots_names", [])
    rules["scrapers"].setdefault("block_empty_user_agent", True)
    rules["datacenter_browsers"].setdefault("asns", [])
    rules["datacenter_browsers"].setdefault("good_bot_patterns", [])
    rules["honeypot"].setdefault("path", "/bot-trap/")
    if not rules["honeypot"]["path"].startswith("/"):
        die("rules.honeypot.path must start with /")
    rl = cfg.setdefault("rate_limit", {})
    rl.setdefault("default", {"rate": 10, "burst": 50})
    rl.setdefault("ignore_query_args", [])
    rl.setdefault("exempt_ips_file", "")
    if rl["exempt_ips_file"] and not str(rl["exempt_ips_file"]).startswith("/"):
        die("rate_limit.exempt_ips_file must be an absolute path")
    log = cfg.setdefault("logging", {})
    log.setdefault("file", "/var/log/nginx/bot-defender.log")
    log.setdefault("mode", "matched")
    if log["mode"] not in ("matched", "all", "off"):
        die("logging.mode must be matched, all or off")
    ng = cfg.setdefault("nginx", {}) or {}
    cfg["nginx"] = ng
    lp = ng.get("legacy_prefix") or ng.get("legacy_prefixes") or []
    if isinstance(lp, str):
        lp = [lp] if lp else []
    for x in lp:
        if not re.fullmatch(r"[a-z][a-z0-9_]*", str(x)):
            die("nginx.legacy_prefix entries must be lowercase letters, digits or _")
    ng["legacy_prefixes"] = [str(x) for x in lp]
    lists = cfg.get("lists") or {}
    cfg["lists"] = lists
    ai_list = lists.get("ai_crawlers") or {}
    lists["ai_crawlers"] = ai_list
    ai_list.setdefault("enabled", False)
    ai_list.setdefault("url", AI_URL)
    ai_list.setdefault("include", ["training", "data"])
    ai_list.setdefault("exclude", [])
    for kind in ai_list["include"]:
        if kind not in KINDS:
            die(f"lists.ai_crawlers.include: unknown kind {kind} (use {', '.join(KINDS)})")
    cfg["ai_list_names"] = list_names(cfg)
    cs = cfg.setdefault("crowdsec", {})
    cs.setdefault("enabled", False)
    cs.setdefault("bouncer", "firewall")
    cs.setdefault("ban_duration", "4h")
    cs.setdefault("honeypot_ban", "24h")
    cs.setdefault("collections", [])
    cs.setdefault("storm", {"count": 30, "window_seconds": 60, "ban": "2h"})
    lg = cs.setdefault("login_guard", {})
    lg.setdefault("enabled", False)
    lg.setdefault("paths", [])
    lg.setdefault("status", 401)
    lg.setdefault("attempts", 3)
    lg.setdefault("window", "1h")
    lg.setdefault("bans", ["15m", "4h", "87600h"])
    lg.setdefault("memory", "720h")
    if lg["enabled"]:
        if not lg["paths"] or not all(str(p).startswith("/") and "'" not in str(p) for p in lg["paths"]):
            die("crowdsec.login_guard.paths: list of paths starting with / (no quotes)")
        if int(lg["attempts"]) < 2:
            die("crowdsec.login_guard.attempts must be 2 or more")
        if not lg["bans"]:
            die("crowdsec.login_guard.bans needs at least one duration")
        for key in ("window", "memory"):
            seconds(lg[key], f"crowdsec.login_guard.{key}")
        for b in lg["bans"]:
            seconds(b, "crowdsec.login_guard.bans")
    names = set()
    for site in cfg.setdefault("sites", []) or []:
        if "name" not in site or not site.get("domains"):
            die("every site needs a name and a list of domains")
        site["slug"] = slug(site["name"])
        if site["slug"] in names:
            die(f"duplicate site name {site['name']}")
        names.add(site["slug"])
        site.setdefault("policy", "production")
        if site["policy"] not in POLICIES:
            die(f"site {site['name']}: policy must be one of {POLICIES}")
        site.setdefault("rate_limit", dict(rl["default"]))
        site.setdefault("exempt_paths", [])
        site.setdefault("rate_limit_exempt_paths", [])
        robots = site.setdefault("robots", {})
        robots.setdefault("mode", "nginx")
        robots.setdefault("source", "")
        robots.setdefault("root", "")
        if robots["mode"] not in ("nginx", "file", "off"):
            die(f"site {site['name']}: robots.mode must be nginx, file or off")
        if robots["mode"] == "file" and not robots["root"]:
            die(f"site {site['name']}: robots.mode file needs robots.root")
        site.setdefault("honeypot_inject", False)
        site.setdefault("access_log", "")
    return cfg


def seconds(duration, where):
    """CrowdSec duration (30s, 15m, 4h) -> seconds; dies on anything else."""
    m = re.fullmatch(r"([0-9]+)([smh])", str(duration))
    if not m or int(m.group(1)) == 0:
        die(f"{where}: {duration!r} is not a duration like 30s, 15m or 4h")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)]


def list_names(cfg):
    """Names from the cached AI crawler list that the hand-written patterns do not already cover."""
    ai_list = cfg["lists"]["ai_crawlers"]
    rule = cfg["rules"]["ai_trainers"]
    cache = os.path.join(STATE, "lists", "ai_crawlers.json")
    if not ai_list["enabled"] or rule["action"] == "off" or not os.path.isfile(cache):
        return []
    try:
        with open(cache) as fh:
            entries = json.load(fh).get("entries", [])
    except ValueError:
        return []
    manual = [re.compile(p, re.I) for p in rule["patterns"] + cfg["rules"]["bad_bots"]["patterns"]]
    return [n for n in selected(entries, ai_list["include"], ai_list["exclude"])
            if not any(rx.search(n) for rx in manual)]


# --------------------------------------------------------------------------- nginx


def host_key_map(varname, entries, comment):
    """map "$host$uri" -> 1 for (domain, regex-prefix) pairs."""
    out = [f"# {comment}", f'map "$host$uri" {varname} {{', "    default 0;"]
    for domain, path_re in entries:
        out.append(f"    '~^{re.escape(domain)}{path_re}' 1;")
    out.append("}")
    return "\n".join(out)


def render_http(cfg):
    r = cfg["rules"]
    L = []
    L.append("# Generated by bot-defender — do not edit, edit /etc/bot-defender/config.yml")
    L.append("# and run `bot-defender apply`. Context: http.")
    L.append("")

    # Trusted IPs
    L.append("# Trusted IPs: never rate limited, exempt from scraper and datacenter rules")
    L.append("geo $bd_trusted {")
    L.append("    default 0;")
    for ip in cfg["trusted_ips"]:
        L.append(f"    {ip} 1;")
    L.append("}")
    L.append("")

    # Datacenter networks
    L.append("# Datacenter / cloud networks (refreshed by `bot-defender update-asn`)")
    L.append("geo $bd_dc_ip {")
    L.append("    default 0;")
    L.append(f"    include {CIDR_FILE};")
    L.append("}")
    L.append("")

    def ua_map(var, patterns, comment, extra_first=None):
        L.append(f"# {comment}")
        L.append(f"map $http_user_agent {var} {{")
        L.append("    default 0;")
        if extra_first:
            L.extend(extra_first)
        for p in patterns:
            L.append(f"    {q(p)} 1;")
        L.append("}")
        L.append("")

    ua_map("$bd_is_bot", ["bot", "crawl", "spider", "slurp"], "Any self-declared bot (used by internal sites)")
    ua_map("$bd_bad_bot", r["bad_bots"]["patterns"] if r["bad_bots"]["action"] != "off" else [],
           "SEO scrapers, headless browsers, generic crawlers")
    ai_patterns = r["ai_trainers"]["patterns"] + [token_regex(n) for n in cfg["ai_list_names"]]
    ua_map("$bd_ai_trainer", ai_patterns if r["ai_trainers"]["action"] != "off" else [],
           "AI training crawlers (hand-written patterns, then names from lists.ai_crawlers)")

    scr = r["scrapers"]
    L.append("# Programmatic HTTP clients (raw match, before the trusted-IP exemption)")
    L.append("map $http_user_agent $bd_scraper_raw {")
    L.append("    default 0;")
    if scr["action"] != "off":
        if scr["block_empty_user_agent"]:
            L.append('    "" 1;')
        for p in scr["patterns"]:
            L.append(f"    {q(p)} 1;")
    L.append("}")
    L.append("")

    dc = r["datacenter_browsers"]
    L.append("# Looks like a browser: contains Mozilla/ and matches no known good bot")
    L.append("map $http_user_agent $bd_browser_ua {")
    L.append("    default 0;")
    if dc["action"] != "off":
        for p in dc["good_bot_patterns"]:
            L.append(f"    {q(p)} 0;")
        L.append("    '~Mozilla/' 1;")
    L.append("}")
    L.append("")
    L.append("# Browser User-Agent coming from a datacenter network")
    L.append('map "$bd_dc_ip$bd_browser_ua" $bd_dc_browser {')
    L.append("    default 0;")
    L.append('    "11" 1;')
    L.append("}")
    L.append("")

    hp = r["honeypot"]
    L.append("# Honeypot path")
    L.append("map $uri $bd_honeypot {")
    L.append("    default 0;")
    if hp["action"] != "off":
        L.append(f"    '~^{re.escape(hp['path'])}' 1;")
    L.append("}")
    L.append("")

    # Per-site host maps
    policy_entries = []
    exempt_entries = []
    rl_exempt_entries = []
    for s in cfg["sites"]:
        for d in s["domains"]:
            policy_entries.append((d, s["policy"]))
            for p in s["exempt_paths"]:
                exempt_entries.append((d, p))
            for p in s["rate_limit_exempt_paths"]:
                rl_exempt_entries.append((d, p))
    L.append("# Site policy by host name")
    L.append("map $host $bd_site_policy {")
    L.append("    default production;")
    for d, pol in policy_entries:
        L.append(f"    '{d}' {pol};")
    L.append("}")
    L.append("")
    L.append(host_key_map("$bd_exempt", exempt_entries, "Paths that bypass every rule"))
    L.append("")
    L.append(host_key_map("$bd_rl_path_exempt", rl_exempt_entries, "Paths exempt from rate limiting"))
    L.append("")

    args = cfg["rate_limit"]["ignore_query_args"]
    L.append("# Requests carrying ignored query arguments are not rate limited")
    if args:
        key = "".join(f"$arg_{a}" for a in args)
        L.append(f'map "{key}" $bd_rl_arg_exempt {{')
        L.append('    "" 0;')
        L.append("    default 1;")
        L.append("}")
    else:
        L.append("map $uri $bd_rl_arg_exempt { default 0; }")
    L.append("")
    ips_file = cfg["rate_limit"]["exempt_ips_file"]
    if ips_file:
        L.append("# IPs exempt from rate limiting only, kept by an external job (e.g. signed-in staff)")
        L.append("geo $bd_rl_ip_exempt {")
        L.append("    default 0;")
        L.append(f"    include {ips_file};")
        L.append("}")
    else:
        L.append("map $uri $bd_rl_ip_exempt { default 0; }")
    L.append("")
    L.append("# Rate-limit key: empty key = not counted")
    L.append('map "$bd_trusted$bd_rl_path_exempt$bd_rl_arg_exempt$bd_rl_ip_exempt" $bd_rl_key {')
    L.append('    "0000" $binary_remote_addr;')
    L.append('    default "";')
    L.append("}")
    L.append("")

    # Decision chain
    L.append("# Decision: first matching rule wins")
    L.append('map "$bd_site_policy:$bd_exempt$bd_honeypot$bd_bad_bot$bd_ai_trainer$bd_trusted$bd_scraper_raw$bd_dc_browser$bd_is_bot" $bd_decision {')
    L.append("    default ok;")
    L.append("    '~^[a-z]+:1' exempt;")
    L.append("    '~^[a-z]+:01' honeypot;")
    L.append("    '~^[a-z]+:001' bad-bot;")
    L.append("    '~^[a-z]+:0001' ai-trainer;")
    L.append("    '~^[a-z]+:00001' trusted;")
    L.append("    '~^[a-z]+:000001' scraper;")
    L.append("    '~^[a-z]+:0000001' dc-browser;")
    L.append("    '~^internal:00000001' any-bot;")
    L.append("}")
    L.append("")

    blocking = {
        "honeypot": hp["action"] == "block",
        "bad-bot": r["bad_bots"]["action"] == "block",
        "ai-trainer": r["ai_trainers"]["action"] == "block",
        "scraper": scr["action"] == "block",
        "dc-browser": dc["action"] == "block",
        "any-bot": True,
    }
    L.append("# Which decisions turn into a 403 (rules with action: block)")
    L.append("map $bd_decision $bd_block {")
    L.append("    default 0;")
    for name, on in blocking.items():
        if on:
            L.append(f"    {name} 1;")
    L.append("}")
    L.append("")

    mode = cfg["logging"]["mode"]
    L.append("# Decision log filter")
    L.append("map $bd_decision $bd_log_it {")
    if mode == "all":
        L.append("    default 1;")
    elif mode == "off":
        L.append("    default 0;")
    else:
        L.append("    default 1;")
        L.append("    ok 0;")
        L.append("    trusted 0;")
        L.append("    exempt 0;")
    L.append("}")
    L.append("log_format bd_decision '$time_iso8601 $remote_addr decision=$bd_decision status=$status "
             "host=$host \"$request\" \"$http_user_agent\"';")
    L.append("")

    # Rate limit zones
    d = cfg["rate_limit"]["default"]
    L.append("# Rate-limit zones")
    L.append("limit_req_status 429;")
    L.append(f"limit_req_zone $bd_rl_key zone=bd_public:10m rate={int(d['rate'])}r/s;")
    for s in cfg["sites"]:
        L.append(f"limit_req_zone $bd_rl_key zone=bd_rl_{s['slug']}:10m rate={int(s['rate_limit']['rate'])}r/s;")
    L.append("")

    # Legacy aliases: servers that already used hand-written maps with another prefix
    for prefix in cfg["nginx"]["legacy_prefixes"]:
        L.append(f"# Aliases for server blocks written before bot-defender (nginx.legacy_prefix: {prefix})")
        for name in ("is_bot", "bad_bot", "ai_trainer", "trusted", "dc_ip", "decision", "block"):
            L.append(f"map $bd_{name} ${prefix}_{name} {{ default $bd_{name}; }}")
        L.append(f"map $bd_trusted ${prefix}_local_ip {{ default $bd_trusted; }}")
        L.append(f'map "$bd_trusted$bd_scraper_raw" ${prefix}_scraper_ua {{ default 0; "01" 1; }}')
        L.append(f"limit_req_zone $binary_remote_addr zone={prefix}_public:10m rate={int(d['rate'])}r/s;")
        L.append("")
    return "\n".join(L) + "\n"


def render_site(cfg, s):
    hp = cfg["rules"]["honeypot"]
    L = []
    L.append(f"# Generated by bot-defender for site '{s['name']}' — context: server.")
    L.append(f"# Add to the server block:  include {NGINX_DIR}/sites/{s['slug']}.conf;")
    L.append("")
    L.append("if ($bd_block) { return 403; }")
    burst = int(s["rate_limit"].get("burst", 50))
    L.append(f"limit_req zone=bd_rl_{s['slug']} burst={burst} nodelay;")
    if s["access_log"]:
        L.append(f"access_log {s['access_log']};")
    if cfg["logging"]["mode"] != "off":
        L.append(f"access_log {cfg['logging']['file']} bd_decision if=$bd_log_it;")
    if s["policy"] in ("prelaunch", "internal"):
        L.append('add_header X-Robots-Tag "noindex, nofollow" always;')
    if s["robots"]["mode"] == "nginx":
        L.append("")
        L.append("location = /robots.txt {")
        L.append("    auth_basic off;")
        L.append("    default_type text/plain;")
        L.append(f"    alias {NGINX_DIR}/robots/{s['slug']}.txt;")
        L.append("}")
    if s["honeypot_inject"] and hp["action"] != "off":
        L.append("")
        L.append("# Invisible link to the honeypot path (only crawlers that ignore robots.txt follow it)")
        L.append("sub_filter_once on;")
        L.append(f"sub_filter '</body>' '<a href=\"{hp['path']}\" rel=\"nofollow\" aria-hidden=\"true\" "
                 f"tabindex=\"-1\" style=\"display:none\">.</a></body>';")
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- robots


def render_robots(cfg, s):
    hp = cfg["rules"]["honeypot"]
    if s["policy"] in ("prelaunch", "internal"):
        return "User-agent: *\nDisallow: /\n"
    base = ""
    src = s["robots"]["source"]
    if src and os.path.isfile(src):
        with open(src) as fh:
            base = fh.read().rstrip("\n") + "\n"
    if not base.strip():
        base = "User-agent: *\nAllow: /\n"
    lower = base.lower()
    ai = cfg["rules"]["ai_trainers"]
    listed = {n.lower() for n in ai["robots_names"]}
    names = ai["robots_names"] + [n for n in cfg["ai_list_names"] if n.lower() not in listed]
    names = [n for n in names if f"user-agent: {n.lower()}" not in lower]
    out = [base]
    if names and ai["action"] != "off":
        out.append("\n# AI training crawlers: no access")
        out.extend(f"User-agent: {n}" for n in names)
        out.append("Disallow: /")
        out.append("")
    if hp["action"] != "off" and hp["path"].lower() not in lower:
        out.append("\n# Trap: polite crawlers never request this path")
        out.append("User-agent: *")
        out.append(f"Disallow: {hp['path']}")
        out.append("")
    return "\n".join(out).replace("\n\n\n", "\n\n")


# --------------------------------------------------------------------------- crowdsec


def render_crowdsec(cfg):
    cs = cfg["crowdsec"]
    hp = cfg["rules"]["honeypot"]
    storm = cs["storm"]
    files = {}
    ips = [ip for ip in cfg["trusted_ips"] if ip.endswith("/32") or ip.endswith("/128") or "/" not in ip]
    cidrs = [ip for ip in cfg["trusted_ips"] if ip not in ips]
    wl = ["name: bot-defender/whitelists", "description: \"Trusted IPs from bot-defender\"", "whitelist:",
          "  reason: \"bot-defender trusted_ips\""]
    if ips:
        wl.append("  ip:")
        wl.extend(f"    - \"{ip.split('/')[0]}\"" for ip in ips)
    if cidrs:
        wl.append("  cidr:")
        wl.extend(f"    - \"{c}\"" for c in cidrs)
    files[f"{CROWDSEC_DIR}/parsers/s02-enrich/bot-defender-whitelist.yaml"] = "\n".join(wl) + "\n"

    leak = max(1, int(round(storm["window_seconds"] / max(1, int(storm["count"])))))
    files[f"{CROWDSEC_DIR}/scenarios/bot-defender-http-storm.yaml"] = f"""type: leaky
name: bot-defender/http-storm
description: "One IP keeps receiving 403/429 from nginx ({storm['count']} in {storm['window_seconds']}s)"
filter: "evt.Meta.log_type == 'http_access-log' && evt.Meta.http_status in ['403', '429']"
groupby: evt.Meta.source_ip
capacity: {int(storm['count'])}
leakspeed: {leak}s
blackhole: 5m
labels:
  service: http
  type: scan
  remediation: true
"""
    files[f"{CROWDSEC_DIR}/scenarios/bot-defender-http-honeypot.yaml"] = f"""type: trigger
name: bot-defender/http-honeypot
description: "Client requested the honeypot path that robots.txt forbids"
filter: "evt.Meta.log_type == 'http_access-log' && evt.Meta.http_path startsWith '{hp['path']}'"
groupby: evt.Meta.source_ip
blackhole: 1m
labels:
  service: http
  type: scan
  remediation: true
"""
    lg = cs["login_guard"]
    login_profile = ""
    if lg["enabled"]:
        attempts = int(lg["attempts"])
        leak = max(1, seconds(lg["window"], "window") // (attempts - 1))
        paths = ", ".join(f"'{p}'" for p in lg["paths"])
        files[f"{CROWDSEC_DIR}/scenarios/bot-defender-http-login-bf.yaml"] = f"""type: leaky
name: bot-defender/http-login-bf
description: "Wrong logins: {attempts} answers {int(lg['status'])} on a login path within {lg['window']}"
filter: "evt.Meta.log_type == 'http_access-log' && evt.Parsed.verb == 'POST' && evt.Meta.http_status == '{int(lg['status'])}' && evt.Meta.http_path in [{paths}]"
groupby: evt.Meta.source_ip
capacity: {attempts - 1}
leakspeed: {leak}s
blackhole: 1m
labels:
  service: http
  type: bruteforce
  remediation: true
"""
        # Ban N+1 is longer than ban N: the count covers every decision on the IP in `memory`
        # (CrowdSec keeps expired decisions until it flushes alerts: keep db flush max_age >= memory)
        count = f"GetDecisionsSinceCount(Alert.GetValue(), '{lg['memory']}')"
        bans = [str(b) for b in lg["bans"]]
        expr = f"'{bans[-1]}'"
        for i in range(len(bans) - 2, -1, -1):
            expr = f"{count} < {i + 1} ? '{bans[i]}' : ({expr})"
        login_profile = f"""name: bot_defender_login_guard
filters:
  - Alert.Remediation == true && Alert.GetScenario() == "bot-defender/http-login-bf"
decisions:
  - type: ban
    duration: {bans[0]}
duration_expr: "{expr}"
on_success: break
---
"""
    files[f"{CROWDSEC_DIR}/profiles.yaml"] = f"""# Generated by bot-defender
{login_profile}name: bot_defender_honeypot
filters:
  - Alert.Remediation == true && Alert.GetScenario() == "bot-defender/http-honeypot"
decisions:
  - type: ban
    duration: {cs['honeypot_ban']}
on_success: break
---
name: bot_defender_storm
filters:
  - Alert.Remediation == true && Alert.GetScenario() == "bot-defender/http-storm"
decisions:
  - type: ban
    duration: {storm['ban']}
on_success: break
---
name: default_ip_remediation
filters:
  - Alert.Remediation == true && Alert.GetScope() == "Ip"
decisions:
  - type: ban
    duration: {cs['ban_duration']}
on_success: break
---
name: default_range_remediation
filters:
  - Alert.Remediation == true && Alert.GetScope() == "Range"
decisions:
  - type: ban
    duration: {cs['ban_duration']}
on_success: break
"""
    files[f"{CROWDSEC_DIR}/acquis.d/bot-defender-nginx.yaml"] = """filenames:
  - /var/log/nginx/*access*.log
labels:
  type: nginx
"""
    if any("sshd" in c for c in cs["collections"]):
        files[f"{CROWDSEC_DIR}/acquis.d/bot-defender-sshd.yaml"] = """source: journalctl
journalctl_filter:
  - "_SYSTEMD_UNIT=ssh.service"
labels:
  type: syslog
"""
    return files


# --------------------------------------------------------------------------- main


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    cfg = load(sys.argv[1])
    out = sys.argv[2]

    def write(path, content):
        full = os.path.join(out, path.lstrip("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(content)

    write(HTTP_CONF, render_http(cfg))
    for s in cfg["sites"]:
        write(f"{NGINX_DIR}/sites/{s['slug']}.conf", render_site(cfg, s))
        if s["robots"]["mode"] == "nginx":
            write(f"{NGINX_DIR}/robots/{s['slug']}.txt", render_robots(cfg, s))
        elif s["robots"]["mode"] == "file":
            write(os.path.join(s["robots"]["root"], "robots.txt"), render_robots(cfg, s))
    if cfg["crowdsec"]["enabled"]:
        for path, content in render_crowdsec(cfg).items():
            write(path, content)
    # Summary for the shell wrapper
    summary = {
        "asns": [int(a) for a in cfg["rules"]["datacenter_browsers"]["asns"]],
        "ai_list": {"enabled": cfg["lists"]["ai_crawlers"]["enabled"], "names": len(cfg["ai_list_names"])},
        "dc_enabled": cfg["rules"]["datacenter_browsers"]["action"] != "off",
        "sites": [{"name": s["name"], "slug": s["slug"], "domains": s["domains"], "policy": s["policy"],
                   "robots_mode": s["robots"]["mode"], "access_log": s["access_log"]} for s in cfg["sites"]],
        "crowdsec": cfg["crowdsec"],
        "honeypot_path": cfg["rules"]["honeypot"]["path"],
        "log_file": cfg["logging"]["file"],
        "log_mode": cfg["logging"]["mode"],
        "rl_exempt_ips_file": cfg["rate_limit"]["exempt_ips_file"],
        "actions": {k: cfg["rules"][k]["action"] for k in cfg["rules"]},
    }
    with open(os.path.join(out, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)


if __name__ == "__main__":
    main()
