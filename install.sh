#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ $EUID == 0 ]]; then echo 'Run as your desktop user without sudo.'; exit 1; fi
user=$(id -un)
[[ $user =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] || exit 1
/usr/bin/python3 -c 'import sqlite3,gi,cairo;gi.require_version("Gtk","3.0"); from gi.repository import Gtk'
command -v ping >/dev/null
router=${1:-192.168.50.1}
gateway=${2:-}
extra=("${@:3}")
options="--router $router --port 5514"
if [[ -n $gateway ]]; then options+=" --gateway $gateway"; fi
for sender in "${extra[@]}"; do
    [[ -n $sender ]] || exit 1
    options+=" --sender $sender"
done
/usr/bin/python3 -c 'import ipaddress,sys; [ipaddress.IPv4Address(x) for x in sys.argv[1:] if x]' "$router" "$gateway" "${extra[@]}"
id=io.github.StarryEyedWanderer.RouterLogger
sudo install -d /opt/router-logger /etc/router-logger
for tool in curl iw tracepath; do
    command -v "$tool" >/dev/null || echo "Optional tool unavailable: $tool"
done
sudo install -m644 collector.py dashboard.py diagnostics.py analysis_report.py /opt/router-logger/
sudo install -Dm644 "$id.desktop" "/usr/share/applications/$id.desktop"
sudo install -Dm644 icon.svg "/usr/share/icons/hicolor/scalable/apps/$id.svg"
if command -v gtk-update-icon-cache >/dev/null; then sudo gtk-update-icon-cache -f -t /usr/share/icons/hicolor; fi
printf 'OPTIONS="%s"\n' "$options" | sudo tee /etc/router-logger.conf >/dev/null
sed "s/@USER@/$user/" router-logger.service | sudo tee /etc/systemd/system/router-logger.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable router-logger.service
sudo systemctl restart router-logger.service
sleep 2
sudo systemctl is-active router-logger.service
echo 'Open Router Logger from the application launcher.'
