#!/usr/bin/env bash
# Installs the Harbor hub on a Linux server (Ubuntu/Debian with systemd).
# Usage:  sudo bash install.sh        (harbor-hub binary must be next to this file)
set -euo pipefail

PORT="${PORT:-47900}"
here="$(cd "$(dirname "$0")" && pwd)"

[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
[ -f "$here/harbor-hub" ] || { echo "harbor-hub is not next to install.sh." >&2; exit 1; }

id harbor-hub >/dev/null 2>&1 || \
  useradd --system --home-dir /var/lib/harbor-hub --shell /usr/sbin/nologin harbor-hub
install -d -o harbor-hub -g harbor-hub -m 750 /var/lib/harbor-hub
install -m 755 "$here/harbor-hub" /usr/local/bin/harbor-hub

cat > /etc/systemd/system/harbor-hub.service <<UNIT
[Unit]
Description=Harbor hub
After=network-online.target
Wants=network-online.target

[Service]
User=harbor-hub
Environment=HARBOR_HUB_LISTEN=0.0.0.0:${PORT}
Environment=HARBOR_HUB_DATA=/var/lib/harbor-hub
ExecStart=/usr/local/bin/harbor-hub
Restart=always
RestartSec=2
LimitNOFILE=65536
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6
ReadWritePaths=/var/lib/harbor-hub

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable harbor-hub >/dev/null
systemctl restart harbor-hub

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "${PORT}/tcp" >/dev/null
  echo "firewall (ufw): port ${PORT}/tcp opened"
fi

sleep 1
systemctl is-active --quiet harbor-hub || { journalctl -u harbor-hub -n 30 --no-pager; exit 1; }
ss -ltn | grep -q ":${PORT} " || { echo "hub is running but not listening on ${PORT}" >&2; exit 1; }
echo "OK: Harbor hub is running on port ${PORT}."
echo "Logs:   journalctl -u harbor-hub -f"
echo "Backup: /var/lib/harbor-hub/hosts.txt (losing it gives every computer a new ID)"
