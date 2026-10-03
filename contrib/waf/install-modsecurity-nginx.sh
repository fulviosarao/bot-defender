#!/usr/bin/env bash
# Install ModSecurity v3 + OWASP Core Rule Set for the distribution nginx on Debian/Ubuntu.
#
# What it does:
#   1. apt: libmodsecurity3, libmodsecurity-dev, modsecurity-crs, build tools
#   2. builds the ModSecurity-nginx connector as a dynamic module against the exact
#      running nginx version (nginx must be built --with-compat, distribution packages are)
#   3. writes /etc/nginx/modsec/ (engine config, CRS includes) and enables the WAF for
#      every server block in DetectionOnly mode (audit log only, nothing blocked)
#   4. installs an apt hook that disables the WAF instead of leaving nginx down if a
#      future nginx upgrade breaks the module, plus logrotate for the audit log
#
# Blocking mode is opted in per site: see enable-blocking.sh and the README.
# Re-running the script rebuilds the module (use after an nginx upgrade).
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
CONNECTOR_VERSION="${CONNECTOR_VERSION:-1.0.3}"
BUILD=/usr/local/src/modsecurity-nginx
command -v nginx >/dev/null || { echo "nginx not found"; exit 1; }
NGX_VER=$(nginx -v 2>&1 | sed -n 's#.*nginx/\([0-9.]*\).*#\1#p')
nginx -V 2>&1 | grep -q -- --with-compat || { echo "nginx was not built with --with-compat; cannot add a dynamic module"; exit 1; }
echo "==> nginx $NGX_VER"

echo "==> Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -o Dpkg::Options::=--force-confold libmodsecurity3 libmodsecurity-dev modsecurity-crs \
  gcc make libpcre3-dev zlib1g-dev libssl-dev curl >/dev/null

echo "==> Building the connector for nginx $NGX_VER"
mkdir -p "$BUILD" && cd "$BUILD"
[ -f "nginx-$NGX_VER.tar.gz" ] || curl -fsSL -o "nginx-$NGX_VER.tar.gz" "https://nginx.org/download/nginx-$NGX_VER.tar.gz"
[ -f "connector-$CONNECTOR_VERSION.tar.gz" ] || curl -fsSL -o "connector-$CONNECTOR_VERSION.tar.gz" \
  "https://github.com/owasp-modsecurity/ModSecurity-nginx/archive/refs/tags/v$CONNECTOR_VERSION.tar.gz"
rm -rf "nginx-$NGX_VER" "ModSecurity-nginx-$CONNECTOR_VERSION"
tar xzf "nginx-$NGX_VER.tar.gz"; tar xzf "connector-$CONNECTOR_VERSION.tar.gz"
cd "nginx-$NGX_VER"
./configure --with-compat --add-dynamic-module="../ModSecurity-nginx-$CONNECTOR_VERSION" >configure.log 2>&1
make modules >make.log 2>&1
install -m 0644 objs/ngx_http_modsecurity_module.so /usr/lib/nginx/modules/
mkdir -p /usr/share/nginx/modules-available /etc/nginx/modules-enabled
echo 'load_module modules/ngx_http_modsecurity_module.so;' > /usr/share/nginx/modules-available/mod-http-modsecurity.conf
ln -sfn /usr/share/nginx/modules-available/mod-http-modsecurity.conf /etc/nginx/modules-enabled/50-mod-http-modsecurity.conf

echo "==> Writing configuration"
mkdir -p /etc/nginx/modsec/nginx /etc/nginx/modsec/sites
if [ ! -f /etc/nginx/modsec/modsecurity.conf ]; then
  sed -e 's#^SecAuditLog .*#SecAuditLog /var/log/modsecurity/audit.log#' \
      -e 's#^SecUnicodeMapFile unicode.mapping 20127#SecUnicodeMapFile /etc/modsecurity/unicode.mapping 20127#' \
      -e 's#^SecResponseBodyAccess On#SecResponseBodyAccess Off#' \
      -e 's/^SecRequestBodyInMemoryLimit/#&/' \
      /etc/modsecurity/modsecurity.conf-recommended > /etc/nginx/modsec/modsecurity.conf
fi
cat > /etc/nginx/modsec/main.conf <<'CONF'
# ModSecurity v3 + OWASP Core Rule Set (package modsecurity-crs)
# Engine default: DetectionOnly (audit log, never blocks). Sites opt in to blocking
# with a file under /etc/nginx/modsec/sites/ (see enable-blocking.sh).
Include /etc/nginx/modsec/modsecurity.conf
Include /etc/modsecurity/crs/crs-setup.conf
Include /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
Include /usr/share/modsecurity-crs/rules/*.conf
Include /etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf
CONF
[ -s /etc/nginx/modsec/nginx/http.conf ] || cat > /etc/nginx/modsec/nginx/http.conf <<'CONF'
# WAF for every server block: detection only (audit log), no blocking
modsecurity on;
modsecurity_rules_file /etc/nginx/modsec/main.conf;
CONF
echo 'include /etc/nginx/modsec/nginx/http.conf;' > /etc/nginx/conf.d/modsecurity.conf
# The audit log lives outside /var/log/nginx: the distribution's nginx logrotate rule
# matches /var/log/nginx/*.log, and a second rule for the same file makes logrotate
# fail every night ("duplicate log entry"). Installs made before 1.2.1 are moved over.
sed -i 's#^SecAuditLog /var/log/nginx/modsec_audit.log#SecAuditLog /var/log/modsecurity/audit.log#' /etc/nginx/modsec/modsecurity.conf
mkdir -p /var/log/modsecurity; chown www-data:adm /var/log/modsecurity; chmod 750 /var/log/modsecurity
touch /var/log/modsecurity/audit.log; chown www-data:adm /var/log/modsecurity/audit.log; chmod 640 /var/log/modsecurity/audit.log

cat > /usr/local/sbin/nginx-modsec-guard <<'GUARD'
#!/bin/bash
# Runs after every apt/dpkg operation. If nginx -t fails because of the ModSecurity
# module, disable the WAF (module + directives) and restart nginx, leaving a note.
OUT=$(nginx -t 2>&1) && exit 0
echo "$OUT" | grep -qi "modsecurity" || exit 0
rm -f /etc/nginx/modules-enabled/50-mod-http-modsecurity.conf
for f in /etc/nginx/modsec/nginx/*.conf; do [ -s "$f" ] && mv "$f" "$f.disabled" && : > "$f"; done
nginx -t >/dev/null 2>&1 && systemctl restart nginx
cat > /root/WAF-DISABLED-README.txt <<TXT
$(date '+%F %T') — nginx -t failed after a package operation; the ModSecurity module was disabled automatically.
Rebuild the module for the new nginx version by re-running contrib/waf/install-modsecurity-nginx.sh, then restore:
  for f in /etc/nginx/modsec/nginx/*.conf.disabled; do mv "\$f" "\${f%.disabled}"; done
  nginx -t && systemctl reload nginx
Original error:
$OUT
TXT
GUARD
chmod +x /usr/local/sbin/nginx-modsec-guard
echo 'DPkg::Post-Invoke { "/usr/local/sbin/nginx-modsec-guard || true"; };' > /etc/apt/apt.conf.d/99-nginx-modsecurity-guard
# libmodsecurity keeps the audit log open and ignores USR1 (it kept writing to the
# rotated file for days), so the postrotate reloads nginx gracefully instead.
cat > /etc/logrotate.d/modsec-audit <<'ROT'
/var/log/modsecurity/audit.log {
    weekly
    rotate 8
    missingok
    compress
    delaycompress
    notifempty
    create 0640 www-data adm
    postrotate
        systemctl reload nginx >/dev/null 2>&1 || true
    endscript
}
ROT
# restore directives a previous guard run may have disabled
for f in /etc/nginx/modsec/nginx/*.conf.disabled; do [ -e "$f" ] && mv -f "$f" "${f%.disabled}"; done

echo "==> nginx -t"
nginx -t
SINCE=$(date '+%Y/%m/%d %H:%M:%S'); systemctl reload nginx; sleep 1
if awk -v s="$SINCE" '$1" "$2 >= s && /\[emerg\]/' /var/log/nginx/error.log | grep -q .; then
  awk -v s="$SINCE" '$1" "$2 >= s && /\[emerg\]/' /var/log/nginx/error.log; echo "reload rejected"; exit 1; fi
if command -v cscli >/dev/null; then
  cscli collections install crowdsecurity/modsecurity >/dev/null 2>&1 || true
  printf 'filenames:\n  - /var/log/nginx/error.log\nlabels:\n  type: nginx\n' > /etc/crowdsec/acquis.d/modsecurity-nginx-error.yaml
  systemctl reload crowdsec 2>/dev/null || true
fi
echo "==> Done. WAF active in DetectionOnly on every server block."
echo "    Audit log: /var/log/modsecurity/audit.log   Report: contrib/waf/waf-report.sh [days]"
echo "    Enable blocking per site: contrib/waf/enable-blocking.sh <site> [excluded-path ...]"
