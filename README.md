# Router Logger

A GTK 3 desktop viewer and a systemd collector for Linux. Open **Router Logger** from the application grid. Closing the window leaves collection running. The viewer reads SQLite directly. There is no HTTP server, API or cloud account.

## Install on openSUSE Tumbleweed

Use the desktop account that should own the data. Stop any old UDP listener on port 5514 first. The installer uses sudo for system files and service management.

```sh
sudo zypper install git python3-gobject python3-cairo typelib-1_0-Gtk-3_0 iputils
git clone https://github.com/StarryEyedWanderer/Router-Logger.git
cd Router-Logger
bash install.sh 192.168.50.1
```

The first argument is your router's LAN IPv4 address. To enable five-second ping checks, supply the ISP gateway from your router's WAN routing table as a second argument. For example, replacing the documentation address below with your actual gateway:

```sh
bash install.sh 192.168.50.1 192.0.2.1
```

Re-running the installer updates the software and replaces /etc/router-logger.conf. It keeps existing history. The system service runs under the installing account at boot, even before login. Use a single account per installation. The icon and application entry are system-wide.

## Connect your router

On ASUS, open System Log → General Log and set Remote Log Server to the computer's LAN IPv4 address and Remote Log Server Port to **5514**. Reserve the computer's address in DHCP. If using firewalld, allow UDP 5514 from the router only in the appropriate home network zone. The installer leaves firewall and router settings alone. Avoid forwarding this port from the internet.

Check **Last syslog** for actual reception. **Collecting** means the service is updating its heartbeat. UDP syslog is unauthenticated and unencrypted. The receiver filters by source IPv4 address, which can be spoofed. Use a trusted network. No messages are recovered during sleep, disconnection or shutdown.

```sh
systemctl status router-logger
sudo journalctl -u router-logger -n 30
sudo ss -ulnp | grep 5514
```

## Investigate an interruption

The 15-minute chart shows the latest reply time for each target. Gray means no measurement, amber indicates a probe error, red indicates a missed reply. The optional checks use ICMP to the router, ISP gateway, Cloudflare and Google. Probe errors can occur if ping lacks permissions. The monitor records transitions after three consistent checks and resets after a sampling gap. A missed ping alone cannot establish a cause. DNS and application availability are outside these checks.

Use **Connectivity only** to find transitions, then clear the toggle and examine events around the same local time. Pause the view to read older entries. **Devices** groups the first MAC in each message during the selected period. This list only covers devices mentioned by the router. Severity comes from syslog priority. Search includes the full message. Large searches run in the background.

**Export** writes compressed JSON Lines of matching events plus all probes in the period. Timestamps are Unix seconds, latency is milliseconds, null means no reply and -1 means a probe error. Exports may contain private network identifiers. Keep them private.

History lives in /var/lib/router-logger/history.sqlite with a 30-day rolling cutoff by receipt time. Cleanup runs at startup and every five minutes while running. SQLite reuses free pages, so file size may stay constant. Separate exports, old shell logs and system journals are outside retention. No historical logs are imported.

## Development and removal

Run `/usr/bin/python3 -m unittest -v` from the checkout. To stop and remove the software while keeping the database:

```sh
sudo systemctl disable --now router-logger.service
sudo rm -f /etc/systemd/system/router-logger.service /etc/router-logger.conf
sudo rm -f /opt/router-logger/{collector,dashboard}.py
sudo rm -f /usr/share/applications/io.github.StarryEyedWanderer.RouterLogger.desktop
sudo rm -f /usr/share/icons/hicolor/scalable/apps/io.github.StarryEyedWanderer.RouterLogger.svg
sudo systemctl daemon-reload
```

Remove the remote log destination and any dedicated firewall rule when retiring the collector.
