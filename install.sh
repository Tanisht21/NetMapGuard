#!/usr/bin/env bash
# Install as a systemd service:  sudo bash install.sh
set -euo pipefail
cd "$(dirname "$0")"
id autosiem &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin autosiem
for g in adm systemd-journal; do getent group $g >/dev/null && usermod -aG $g autosiem || true; done
install -d /opt/autosiem && cp -r autosiem requirements.txt /opt/autosiem/
python3 -m venv /opt/autosiem/venv && /opt/autosiem/venv/bin/pip install -q -r /opt/autosiem/requirements.txt
cat > /etc/systemd/system/autosiem.service <<U
[Unit]
Description=AutoSIEM
After=network.target
[Service]
User=autosiem
WorkingDirectory=/opt/autosiem
ExecStart=/opt/autosiem/venv/bin/python -m autosiem
# CAP_DAC_READ_SEARCH: read root-only logs (/var/log/secure, httpd...) without write access. CAP_SYS_PTRACE: see other users' sockets/fds.
AmbientCapabilities=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload && systemctl enable --now autosiem
echo "AutoSIEM running: http://127.0.0.1:8088   (remote server: ssh -L 8088:127.0.0.1:8088 user@server)"
