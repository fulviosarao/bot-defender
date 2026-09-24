#!/usr/bin/env bash
# bot-defender weekly — one report for the past 7 days: traffic and decisions,
# WAF audit (if ModSecurity is installed), CrowdSec alerts and bans.
# Writes /var/log/bot-defender/weekly-<date>.txt and mails it when
# /etc/bot-defender/mail.conf exists (see config.example.yml, section "weekly report").
set -uo pipefail
LIB="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
DAYS="${1:-7}"
OUTDIR=/var/log/bot-defender; mkdir -p "$OUTDIR"
OUT="$OUTDIR/weekly-$(date +%Y-%m-%d).txt"
{
  echo "bot-defender weekly report — $(hostname -f 2>/dev/null || hostname) — $(date -d "$DAYS days ago" +%Y-%m-%d) .. $(date -d yesterday +%Y-%m-%d)"
  echo "generated $(date '+%Y-%m-%d %H:%M %Z')"
  echo; echo "######## 1. Traffic and bot-defender decisions"; echo
  bash "$LIB/report.sh" --days "$DAYS" --top 12 2>&1
  if [ -f /var/log/nginx/modsec_audit.log ] && [ -x /opt/bot-defender/contrib/waf/waf-report.sh ]; then
    echo; echo "######## 2. WAF (ModSecurity + OWASP CRS)"; echo
    bash /opt/bot-defender/contrib/waf/waf-report.sh "$DAYS" 2>&1
    echo; echo "Sites in blocking mode: $(ls /etc/nginx/modsec/sites/ 2>/dev/null | sed 's/\.conf$//' | paste -sd' ' || echo none)"
  fi
  if command -v cscli >/dev/null; then
    echo; echo "######## 3. CrowdSec"; echo
    echo "Alerts in the last $DAYS days, by scenario:"
    cscli alerts list --since "$((DAYS*24))h" -o raw 2>/dev/null | tail -n +2 | awk -F, '{print $2}' | sort | uniq -c | sort -rn | head -15 | awk '{printf "  %6d  %s\n", $1, $2}'
    echo; echo "Active bans now: $(cscli decisions list -o raw 2>/dev/null | tail -n +2 | wc -l)"
    cscli decisions list -o raw 2>/dev/null | tail -n +2 | awk -F, '{print $6}' | sort | uniq -c | sort -rn | head -8 | awk '{printf "  %6d  %s\n", $1, $2}'
  fi
  echo; echo "######## 4. Health"; echo
  printf "  nginx: %s   crowdsec: %s   firewall bouncer: %s\n" "$(systemctl is-active nginx)" "$(systemctl is-active crowdsec 2>/dev/null)" "$(systemctl is-active crowdsec-firewall-bouncer 2>/dev/null)"
  [ -f /root/WAF-DISABLED-README.txt ] && echo "  WARNING: WAF was disabled automatically, see /root/WAF-DISABLED-README.txt"
  echo "  datacenter list: $(grep -c ' 1;' /etc/nginx/bot-defender/datacenter-cidrs.conf 2>/dev/null) prefixes, updated $(date -r /etc/nginx/bot-defender/datacenter-cidrs.conf '+%Y-%m-%d' 2>/dev/null)"
  echo "  disk: $(df -h / | awk 'NR==2{print $5" used"}')   load: $(cut -d' ' -f1-3 /proc/loadavg)"
  echo; echo "######## 5. What to look at"; echo
  echo "  - 'Self-declared bots that were served': new crawler names to add to bad_bots or ai_trainers"
  echo "  - 'Browser-like User-Agents by network': bursts from one hosting network = candidates for datacenter_browsers.asns"
  echo "  - WAF 'Requests ... review for false positives': your own forms or admin pages listed here need an exclusion before enabling blocking"
  echo "  - Rules in 'log' mode with many hits and no false positives: switch them to 'block'"
} > "$OUT" 2>&1
echo "report written to $OUT"
MAILCONF=/etc/bot-defender/mail.conf
if [ -f "$MAILCONF" ]; then
  python3 - "$MAILCONF" "$OUT" <<'PY'
import sys, smtplib, ssl, configparser
from email.message import EmailMessage
cfg = configparser.ConfigParser(); cfg.read(sys.argv[1]); m = cfg["mail"]
body = open(sys.argv[2], errors="replace").read()
msg = EmailMessage()
msg["Subject"] = f"[bot-defender] weekly report {m.get('hostname', '')} {sys.argv[2].split('weekly-')[-1][:-4]}".replace("  ", " ")
msg["From"] = m["from"]; msg["To"] = m["to"]
msg.set_content(body)
port = int(m.get("port", "587"))
if m.get("tls", "starttls") == "ssl":
    s = smtplib.SMTP_SSL(m["host"], port, context=ssl.create_default_context(), timeout=60)
else:
    s = smtplib.SMTP(m["host"], port, timeout=60); s.starttls(context=ssl.create_default_context())
if m.get("user"): s.login(m["user"], m["password"])
s.send_message(msg); s.quit()
print("mailed to", m["to"])
PY
fi
