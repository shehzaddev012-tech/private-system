#!/usr/bin/env bash
# Installs the Helm hub on a Linux server (Ubuntu/Debian with systemd).
# Usage:  sudo bash install.sh        (helm-hub binary must be next to this file)
set -euo pipefail

PORT="${PORT:-47900}"
here="$(cd "$(dirname "$0")" && pwd)"

[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
[ -f "$here/helm-hub" ] || { echo "helm-hub is not next to install.sh." >&2; exit 1; }

id helm-hub >/dev/null 2>&1 || \
  useradd --system --home-dir /var/lib/helm-hub --shell /usr/sbin/nologin helm-hub
install -d -o helm-hub -g helm-hub -m 750 /var/lib/helm-hub
install -m 755 "$here/helm-hub" /usr/local/bin/helm-hub

cat > /etc/systemd/system/helm-hub.service <<UNIT
[Unit]
Description=Helm hub
After=network-online.target
Wants=network-online.target

[Service]
User=helm-hub
Environment=HELM_HUB_LISTEN=0.0.0.0:${PORT}
Environment=HELM_HUB_DATA=/var/lib/helm-hub
ExecStart=/usr/local/bin/helm-hub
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
ReadWritePaths=/var/lib/helm-hub

[Install]
WantedBy=multi-user.target
UNIT

# Never disturb anything else on this server: refuse if the port is taken by another program.
if ss -ltn | grep -q ":${PORT} " && ! systemctl is-active --quiet helm-hub; then
  echo "Port ${PORT} is already used by something else. Re-run with PORT=<free port> sudo -E bash install.sh" >&2
  exit 1
fi

# Daily copy of the id list (losing it would give every computer a new ID); keeps 30 days.
cat > /usr/local/bin/helm-hub-backup <<'BACKUP'
#!/bin/sh
set -e
mkdir -p /var/backups/helm-hub
[ -f /var/lib/helm-hub/hosts.txt ] && cp -p /var/lib/helm-hub/hosts.txt "/var/backups/helm-hub/hosts-$(date +%F).txt"
find /var/backups/helm-hub -name 'hosts-*.txt' -mtime +30 -delete
BACKUP
chmod 755 /usr/local/bin/helm-hub-backup
cat > /etc/systemd/system/helm-hub-backup.service <<UNIT
[Unit]
Description=Back up Helm host ids

[Service]
Type=oneshot
ExecStart=/usr/local/bin/helm-hub-backup
UNIT
cat > /etc/systemd/system/helm-hub-backup.timer <<UNIT
[Unit]
Description=Daily Helm host id backup

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
UNIT

systemctl daemon-reload
systemctl enable --now helm-hub-backup.timer >/dev/null
systemctl enable helm-hub >/dev/null
systemctl restart helm-hub

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "${PORT}/tcp" >/dev/null
  echo "firewall (ufw): port ${PORT}/tcp opened"
fi

sleep 1
systemctl is-active --quiet helm-hub || { journalctl -u helm-hub -n 30 --no-pager; exit 1; }
ss -ltn | grep -q ":${PORT} " || { echo "hub is running but not listening on ${PORT}" >&2; exit 1; }
echo "OK: Helm hub is running on port ${PORT}."
echo "Logs:   journalctl -u helm-hub -f"
echo "Backup: daily copies in /var/backups/helm-hub (source: /var/lib/helm-hub/hosts.txt)"
