#!/usr/bin/env bash
# Switch one site from DetectionOnly to blocking.
# Usage: enable-blocking.sh <site-name> [path-prefix-to-exclude ...]
#   enable-blocking.sh shop /wp-admin/ /wp-json/ /webhook/
# Writes /etc/nginx/modsec/sites/<site>.conf and /etc/nginx/modsec/nginx/<site>.conf,
# then prints the include line to add to the server block.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
SITE="${1:?site name}"; shift
SLUG=$(echo "$SITE" | tr -c 'a-z0-9_\n' '_')
RULES=/etc/nginx/modsec/sites/$SLUG.conf
{
  echo "# $SITE: blocking mode. Excluded path prefixes bypass the WAF entirely."
  echo "SecRuleEngine On"
  ID=100000
  for p in "$@"; do
    ID=$((ID+1))
    echo "SecRule REQUEST_URI \"@beginsWith $p\" \"id:$ID,phase:1,pass,nolog,ctl:ruleEngine=Off\""
  done
} > "$RULES"
printf '# WAF in blocking mode for %s (rules: %s)\nmodsecurity_rules_file %s;\n' "$SITE" "$RULES" "$RULES" > "/etc/nginx/modsec/nginx/$SLUG.conf"
echo "Written $RULES"
echo "Add inside the server block of $SITE, then nginx -t && systemctl reload nginx:"
echo "    include /etc/nginx/modsec/nginx/$SLUG.conf;"
