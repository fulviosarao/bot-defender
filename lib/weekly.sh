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
HOST=$(hostname -f 2>/dev/null || hostname)
{
  echo "bot-defender weekly report — $HOST — $(date -d "$DAYS days ago" +%Y-%m-%d) .. $(date -d yesterday +%Y-%m-%d)"
  echo "generated $(date '+%Y-%m-%d %H:%M %Z')"
  echo; echo "######## 1. Traffic and bot-defender decisions"; echo
  bash "$LIB/report.sh" --days "$DAYS" --top 12 2>&1
  if { [ -f /var/log/modsecurity/audit.log ] || [ -f /var/log/nginx/modsec_audit.log ]; } && [ -x /opt/bot-defender/contrib/waf/waf-report.sh ]; then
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
  if [ -f /var/lib/bot-defender/lists/ai_crawlers.json ]; then
    echo "  AI crawler list: $(python3 -c "import json;d=json.load(open('/var/lib/bot-defender/lists/ai_crawlers.json'));print(len(d['entries']),'usable entries, updated',d['fetched'])" 2>/dev/null)"
    if [ -s /var/log/bot-defender/lists.log ]; then
      echo "  AI crawler list, changes in the last $DAYS days:"
      awk -v since="$(date -d "$DAYS days ago" +%Y-%m-%d)" '$1 >= since {print "    " $0}' /var/log/bot-defender/lists.log | cut -c1-600
    fi
  fi
  echo "  disk: $(df -h / | awk 'NR==2{print $5" used"}')   load: $(cut -d' ' -f1-3 /proc/loadavg)"
  echo; echo "######## 5. What to look at"; echo
  echo "  - 'Self-declared bots that were served': new crawler names to add to bad_bots or ai_trainers"
  echo "  - 'Browser-like User-Agents by network': bursts from one hosting network = candidates for datacenter_browsers.asns"
  echo "  - WAF 'Requests ... review for false positives': your own forms or admin pages listed here need an exclusion before enabling blocking"
  echo "  - Rules in 'log' mode with many hits and no false positives: switch them to 'block'"
} > "$OUT" 2>&1
echo "report written to $OUT"

MAILCONF=/etc/bot-defender/mail.conf
[ -f "$MAILCONF" ] || exit 0
SUBJECT="[bot-defender] weekly report $HOST $(date +%Y-%m-%d)"
CMD=$(awk '/^command *=/{sub(/^[^=]*= */,""); print}' "$MAILCONF")
if [ -n "$CMD" ]; then
  # delivery through an external command: subject as first argument, body on stdin
  $CMD "$SUBJECT" < "$OUT" && echo "mailed via command"
  exit 0
fi
python3 "$LIB/sendmail.py" "$MAILCONF" "$OUT" "$SUBJECT"
