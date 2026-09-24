#!/usr/bin/env bash
# bot-defender report — who visited, who was blocked, who slipped through.
set -uo pipefail
DATE=$(date -d yesterday +%d/%b/%Y); LABEL="yesterday"; DAYS=1; LOGS=(); DECISION_LOG=/var/log/nginx/bot-defender.log; TOP=15; ASN=0
usage() { cat <<EOF
Usage: bot-defender report [--date YYYY-MM-DD|today|yesterday] [--days N] [--log FILE ...] [--top N] [--asn]
  --date   day to analyse (default yesterday)
  --days   analyse the last N days ending yesterday (reads rotated .gz logs too)
  --log    nginx access log(s) in combined format (default: every /var/log/nginx/*access*.log)
  --top    rows per table (default 15)
  --asn    resolve the network owner of top IPs (whois.cymru.com, needs 'whois')
EOF
}
while [ $# -gt 0 ]; do case "$1" in
  --date) shift; case "$1" in today) DATE=$(date +%d/%b/%Y); LABEL=today;; yesterday) ;; *) DATE=$(date -d "$1" +%d/%b/%Y); LABEL="$1";; esac;;
  --days) shift; DAYS="$1"; LABEL="last $1 days";;
  --log) shift; LOGS+=("$1");;
  --top) shift; TOP="$1";;
  --asn) ASN=1;;
  -h|--help) usage; exit 0;;
  *) echo "unknown option $1" >&2; usage >&2; exit 1;;
esac; shift; done
[ ${#LOGS[@]} -gt 0 ] || LOGS=(/var/log/nginx/*access*.log)
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
if [ "$DAYS" -gt 1 ]; then
  DATES=$(for i in $(seq 1 "$DAYS"); do date -d "$i days ago" +%d/%b/%Y; done | paste -sd'|')
  for f in "${LOGS[@]}"; do [ -f "$f" ] || continue; zgrep -h -E "\[($DATES):" "$f" "$f.1" "$f".*.gz 2>/dev/null; done > "$TMP"
else
  for f in "${LOGS[@]}"; do [ -f "$f" ] && grep -h "\[$DATE:" "$f" "$f.1" 2>/dev/null; done > "$TMP"
fi
TOTAL=$(wc -l < "$TMP")
echo "bot-defender report — $LABEL — $(hostname) — ${#LOGS[@]} log file(s)"
echo "Total requests: $TOTAL"
[ "$TOTAL" -gt 0 ] || exit 0
echo; echo "== Status codes"; awk '{print $9}' "$TMP" | sort | uniq -c | sort -rn | head -8 | awk '{printf "  %6d  %s\n", $1, $2}'
echo; echo "== Top $TOP IPs"
awk '{print $1}' "$TMP" | sort | uniq -c | sort -rn | head -"$TOP" | while read -r n ip; do
  ua=$(grep -F "$ip " "$TMP" | awk -F'"' '{print $6}' | sort | uniq -c | sort -rn | head -1 | sed 's/^ *[0-9]* //' | cut -c1-70)
  if [ "$ASN" = 1 ] && command -v whois >/dev/null; then
    org=$(whois -h whois.cymru.com " -v $ip" 2>/dev/null | tail -1 | awk -F'|' '{gsub(/^ +| +$/,"",$7); print $7}' | cut -c1-30)
    printf "  %6d  %-40s %-30s %s\n" "$n" "$ip" "$org" "$ua"
  else printf "  %6d  %-40s %s\n" "$n" "$ip" "$ua"; fi
done
echo; echo "== Top $TOP User-Agents"
awk -F'"' '{print $6}' "$TMP" | sort | uniq -c | sort -rn | head -"$TOP" | awk '{n=$1; $1=""; printf "  %6d  %s\n", n, substr($0,2,110)}'
echo; echo "== Self-declared bots (User-Agent contains bot/crawl/spider) that were served (2xx/3xx)"
awk -F'"' '$6 ~ /[Bb]ot|[Cc]rawl|[Ss]pider/ {split($3,a," "); if (a[1] ~ /^[23]/) print $6}' "$TMP" | sed -E 's/.*(compatible; *)?([A-Za-z0-9_.-]*([Bb]ot|[Cc]rawl|[Ss]pider)[A-Za-z0-9_./-]*).*/\2/' | sort | uniq -c | sort -rn | head -"$TOP" | awk '{printf "  %6d  %s\n", $1, $2}'
echo; echo "== Browser-like User-Agents by /16 network (bursts from one network = headless browsers)"
awk -F'"' '$6 ~ /^Mozilla/ && $6 !~ /[Bb]ot|[Cc]rawl|[Ss]pider|[Pp]review/ {print $1}' "$TMP" | awk '{ip=$1; if (ip ~ /:/) {split(ip,p,":"); print p[1]":"p[2]":"p[3]"::/48"} else {split(ip,p,"."); print p[1]"."p[2]".0.0/16"} }' | sort | uniq -c | sort -rn | head -"$TOP" | awk '{printf "  %6d  %s\n", $1, $2}'
if [ -s "$DECISION_LOG" ] || [ -s "$DECISION_LOG.1" ]; then
  FROM=$(date -d "$DAYS days ago" +%Y-%m-%d); TO=$(date -d yesterday +%Y-%m-%d)
  DTMP=$(mktemp); zcat -f "$DECISION_LOG".*.gz 2>/dev/null | cat - "$DECISION_LOG.1" "$DECISION_LOG" 2>/dev/null | awk -v a="$FROM" -v b="$TO" '{d=substr($1,1,10)} d>=a && d<=b' > "$DTMP"
  echo; echo "== bot-defender decisions $FROM .. $TO ($(wc -l < "$DTMP") requests hit a rule)"
  awk '{print $3}' "$DTMP" | sort | uniq -c | sort -rn | awk '{printf "  %6d  %s\n", $1, $2}'
  echo; echo "   by host:"; awk '{print $5}' "$DTMP" | sort | uniq -c | sort -rn | head -10 | awk '{printf "  %6d  %s\n", $1, $2}'
  echo; echo "   top User-Agents caught:"
  awk -F'"' '{print $4}' "$DTMP" | sort | uniq -c | sort -rn | head -10 | awk '{n=$1; $1=""; printf "  %6d  %s\n", n, substr($0,2,100)}'
  echo; echo "   top IPs caught:"; awk '{print $2}' "$DTMP" | sort | uniq -c | sort -rn | head -10 | awk '{printf "  %6d  %s\n", $1, $2}'
  rm -f "$DTMP"
fi
