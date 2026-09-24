#!/usr/bin/env bash
# bot-defender installer: run once per server, then edit /etc/bot-defender/config.yml and `bot-defender apply`.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST=/opt/bot-defender
command -v nginx >/dev/null || { echo "nginx not found"; exit 1; }
python3 -c "import yaml" 2>/dev/null || { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y python3-yaml; }
command -v curl >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y curl
if [ "$SRC" != "$DEST" ]; then
  mkdir -p "$DEST"; rm -rf "$DEST/bin" "$DEST/lib"
  cp -a "$SRC/bin" "$SRC/lib" "$SRC/config.example.yml" "$SRC/README.md" "$DEST/"
fi
ln -sfn "$DEST/bin/bot-defender" /usr/local/bin/bot-defender
mkdir -p /etc/bot-defender /var/lib/bot-defender
[ -f /etc/bot-defender/config.yml ] || { cp "$SRC/config.example.yml" /etc/bot-defender/config.yml; echo "created /etc/bot-defender/config.yml from the example — edit it"; }
cat > /etc/cron.d/bot-defender <<'EOF'
# bot-defender: refresh datacenter network list weekly
MAILTO=""
30 5 * * 1 root /usr/local/bin/bot-defender update-asn >/var/log/bot-defender-asn.log 2>&1
EOF
echo "Installed. Next:"
echo "  1. edit /etc/bot-defender/config.yml (trusted_ips, sites)"
echo "  2. bot-defender check"
echo "  3. bot-defender apply"
echo "  4. add 'include /etc/nginx/bot-defender/sites/<site>.conf;' to each server block, then nginx -t && systemctl reload nginx"
echo "  5. bot-defender test"
