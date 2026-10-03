#!/bin/bash
# WAF report from the ModSecurity audit log (serial format).
# Usage: waf-report.sh [days]   (default 1)
# Shows, per host, how many requests the OWASP CRS would block / did block, the
# rules that fired, the client IPs and the request lines (to spot false positives).
DAYS=${1:-1}
SINCE=$(date -d "$DAYS days ago" '+%Y-%m-%d')
# Current path plus the pre-1.2.1 one under /var/log/nginx (still read while it rotates out).
python3 - "$SINCE" /var/log/modsecurity/audit.log /var/log/modsecurity/audit.log.1 \
  /var/log/nginx/modsec_audit.log /var/log/nginx/modsec_audit.log.1 <<'PY'
import re, sys, os, collections
from datetime import datetime
since = sys.argv[1]
entries = []
cur = None
sec = None
for path in sys.argv[2:]:
    if not os.path.isfile(path):
        continue
    for line in open(path, errors="replace"):
        m = re.match(r"^---([A-Za-z0-9]+)---([A-Z])--$", line.strip())
        if m:
            sec = m.group(2)
            if sec == "A":
                cur = {"ip": "", "date": "", "host": "", "req": "", "status": "", "rules": [], "denied": False}
                entries.append(cur)
            continue
        if cur is None:
            continue
        if sec == "A" and line.startswith("["):
            m = re.match(r"\[(\d+)/(\w+)/(\d+):(\d+:\d+:\d+)[^\]]*\] \S+ (\S+)", line)
            if m:
                d = datetime.strptime(f"{m.group(1)} {m.group(2)} {m.group(3)}", "%d %b %Y")
                cur["date"] = d.strftime("%Y-%m-%d")
                cur["ip"] = m.group(5)
        elif sec == "B":
            if not cur["req"] and re.match(r"^[A-Z]+ \S+ HTTP", line):
                cur["req"] = line.strip()
            elif line.lower().startswith("host:"):
                cur["host"] = line.split(":", 1)[1].strip()
        elif sec == "F" and line.startswith("HTTP/"):
            cur["status"] = line.split()[1] if len(line.split()) > 1 else ""
        elif sec == "H" and line.startswith("ModSecurity:"):
            if "Access denied" in line:
                cur["denied"] = True
            m = re.search(r'\[id "(\d+)"\].*?\[msg "([^"]*)"\]', line)
            if m and m.group(1) != "949110" and m.group(1) != "980130":
                cur["rules"].append((m.group(1), m.group(2)))
entries = [e for e in entries if e["date"] >= since]
print(f"WAF report since {since}: {len(entries)} suspicious requests recorded")
print(f"  blocked (403): {sum(1 for e in entries if e['denied'])}   detection-only (served, would be blocked): {sum(1 for e in entries if not e['denied'])}")
def top(title, counter, n=15):
    print(f"\n== {title}")
    for k, v in counter.most_common(n):
        print(f"  {v:6d}  {k}")
top("By host", collections.Counter(e["host"] for e in entries))
top("By rule (what fired)", collections.Counter(f'{r[0]} {r[1]}' for e in entries for r in set(e["rules"])))
top("Top client IPs", collections.Counter(e["ip"] for e in entries), 10)
top("Requests (host + request line) — review for false positives", collections.Counter(f'{e["host"]} {e["req"][:110]}' for e in entries), 20)
PY
