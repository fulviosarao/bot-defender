#!/usr/bin/env bash
# bot-defender test — send crafted requests to each site and compare with expectations.
# Requests go to 127.0.0.1 with the right Host header, so DNS does not matter.
set -uo pipefail
CONFIG="$1"; shift
ONLY="${1:-}"
pass=0; fail=0; skip=0

hit() { # hit <domain> <path> <user-agent> -> http code
  curl -sk -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$1:443:127.0.0.1" -A "$3" "https://$1$2"
}
expect() { # expect <label> <got> <want-regex>
  if [[ "$2" =~ ^($3)$ ]]; then printf '  \033[32mPASS\033[0m %-45s %s\n' "$1" "$2"; pass=$((pass+1))
  else printf '  \033[31mFAIL\033[0m %-45s got %s, wanted %s\n' "$1" "$2" "$3"; fail=$((fail+1)); fi
}

while IFS='|' read -r name domain policy hp robots_mode act_bad act_ai act_hp; do
  [ -n "$ONLY" ] && [ "$ONLY" != "$name" ] && [ "$ONLY" != "$domain" ] && continue
  echo "Site $name ($domain, policy $policy)"
  human="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
  google="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
  expect "human browser -> 200/30x" "$(hit "$domain" / "$human")" "200|301|302"
  if [ "$policy" = internal ]; then expect "Googlebot -> 403 (internal site)" "$(hit "$domain" / "$google")" "403"
  else expect "Googlebot -> 200/30x" "$(hit "$domain" / "$google")" "200|301|302"; fi
  code=$(hit "$domain" / "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)")
  case $act_bad in block) expect "bad bot (Ahrefs) -> 403" "$code" "403";; log) expect "bad bot (Ahrefs) -> served (log mode)" "$code" "200|301|302";; *) skip=$((skip+1));; esac
  code=$(hit "$domain" / "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)")
  case $act_ai in block) expect "AI trainer (GPTBot) -> 403" "$code" "403";; log) expect "AI trainer (GPTBot) -> served (log mode)" "$code" "200|301|302";; *) skip=$((skip+1));; esac
  code=$(hit "$domain" / "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot")
  [ "$policy" = internal ] || expect "AI reader (ChatGPT-User) -> 200/30x" "$code" "200|301|302"
  code=$(hit "$domain" "$hp" "$human")
  case $act_hp in block) expect "honeypot $hp -> 403" "$code" "403";; *) skip=$((skip+1));; esac
  if [ "$robots_mode" != off ]; then
    body=$(curl -sk --max-time 10 --resolve "$domain:443:127.0.0.1" -A "$human" "https://$domain/robots.txt")
    if [ "$policy" = production ]; then
      [ "$act_ai" = off ] || expect "robots.txt lists GPTBot" "$(grep -qi 'User-agent: GPTBot' <<<"$body" && echo yes || echo no)" "yes"
      [ "$act_hp" = off ] || expect "robots.txt disallows honeypot" "$(grep -q "Disallow: $hp" <<<"$body" && echo yes || echo no)" "yes"
    else expect "robots.txt disallows everything" "$(grep -q '^Disallow: /$' <<<"$body" && echo yes || echo no)" "yes"; fi
  fi
  echo "  SKIP scraper and datacenter rules: this host is a trusted IP; test them from an external machine, e.g."
  echo "       curl -sI -A 'python-requests/2.31' https://$domain/ | head -1        (expect 403)"
  echo
done < <(python3 - "$CONFIG" <<'PY'
import sys, yaml
c = yaml.safe_load(open(sys.argv[1]))
r = c["rules"]
for s in c.get("sites") or []:
    print("|".join([s["name"], s["domains"][0], s.get("policy", "production"), r["honeypot"].get("path", "/bot-trap/"),
                    (s.get("robots") or {}).get("mode", "nginx"), r["bad_bots"]["action"], r["ai_trainers"]["action"], r["honeypot"]["action"]]))
PY
)
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
