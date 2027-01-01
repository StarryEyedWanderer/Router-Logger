# Router Logger

A GTK 3 desktop viewer and a systemd collector for Linux. Open **Router Logger** from the application grid. Closing the window leaves collection running. The viewer reads SQLite directly. There is no HTTP server, API or cloud account.

## Install on openSUSE Tumbleweed

Use the desktop account that should own the data. Stop any old UDP listener on port 5514 first. The installer uses sudo for system files and service management.

```sh
sudo zypper install git python3-gobject python3-cairo typelib-1_0-Gtk-3_0 iputils curl iw
git clone https://github.com/StarryEyedWanderer/Router-Logger.git
cd Router-Logger
bash install.sh 192.168.50.1
```

The first argument is your router's LAN IPv4 address. To enable five-second ping checks, supply the ISP gateway from your router's WAN routing table as a second argument. For example, replacing the documentation address below with your actual gateway:

```sh
bash install.sh 192.168.50.1 192.0.2.1
```

Additional IPv4 addresses after the gateway allow other syslog senders, such as a wired printer. Use an empty second argument to skip probes. Replace the example addresses with your own.

```sh
bash install.sh 192.168.50.1 192.0.2.1 192.168.50.20
```

For upgrades, close the viewer, run `git pull --ff-only`, then install again with all desired arguments. The first startup adds a sender column and summarizes recent link events, handshake failures and connectivity warnings. Old records have no sender IP. Back up SQLite with the SQLite backup API if desired before upgrading.

Re-running the installer updates the software and replaces /etc/router-logger.conf. It keeps existing history. The system service runs under the installing account at boot, even before login. Use a single account per installation. The icon and application entry are system-wide.

## Connect your router

On ASUS, open System Log → General Log and set Remote Log Server to the computer's LAN IPv4 address and Remote Log Server Port to **5514**. Reserve the computer's address in DHCP. If using firewalld, allow UDP 5514 only from your router and each configured sender in the appropriate home network zone. The installer leaves firewall and router settings alone. Avoid forwarding this port from the internet.

Check **Last syslog** for actual reception. **Collecting** means the service is updating its heartbeat. UDP syslog is unauthenticated and unencrypted. The receiver filters by source IPv4 address, which can be spoofed. Use a trusted network. No messages are recovered during sleep, disconnection or shutdown.

```sh
systemctl status router-logger
sudo journalctl -u router-logger -n 30
sudo ss -ulnp | grep 5514
```

## Investigate an interruption

The 15-minute chart shows the latest reply time for each target. Gray means no measurement, amber indicates a probe error, red indicates a missed reply. The optional checks use ICMP to the router, ISP gateway, Cloudflare and Google. Probe errors can occur if ping lacks permissions. The monitor records transitions after three consistent checks and resets after a sampling gap. A missed ping alone cannot establish a cause. DNS and application availability are outside these checks.

**Host monitoring** is automatic on Linux. The service checks local Wi-Fi carrier and the IPv4 default route about once per second. It compares CLOCK_BOOTTIME with CLOCK_MONOTONIC to identify sleep lasting at least a second. Sleep and resume times are estimated when the host wakes. The logger cannot observe the network during sleep, identify what triggered sleep, or see very brief changes between samples. Gaps over 25 seconds without sleep evidence are marked unknown. A new service process records the time since the last heartbeat and checks the Linux boot ID for a reboot. No system journal permissions are required.

**History** can filter by sleep and gaps, Wi-Fi, collector activity, incidents and recoveries, links or configuration. Monitoring begins on upgrade. Sleep and link changes discard in-flight ping results and reset the three-check counter. A missing local route or disconnected active Wi-Fi takes precedence over a possible upstream outage. When all targets miss, the router is unreachable from this computer. When only the router replies, the logger flags possible ISP connectivity loss. When the gateway replies but both public targets miss, it reports external reachability loss. These are observations from one computer. A blocked ping or changed gateway can produce similar results.

Use **Connectivity only** to find transitions, then clear the toggle and examine events around the same local time. Pause the view to read older entries. **Devices** groups the first MAC in each message during the selected period. Select a MAC and choose **Confirm or rename** or use **Add MAC**. Give each interface of a physical device the same name to search them together. Removing an identity only clears that MAC's label. The main search matches event text, sender address and confirmed name. A sender is the system forwarding the log and can differ from the MAC mentioned in the message. Severity comes from syslog priority. Search includes the full message. Large searches run in the background.

**History** keeps incident summaries, Ethernet link transitions, collector configuration changes and manual notes indefinitely. Repeated four-way handshake timeouts from the same sender and MAC within 60 seconds of each other count as one incident. Counts represent messages. Use **Add entry** to document router or printer changes and resolutions. The collector cannot observe arbitrary changes to device settings. Avoid secrets in notes.

**Export** lets you set local start and end dates and times in 24-hour format. Both minutes are included. Enter the same minute twice to capture one minute. The dashboard period sets the initial values only. Missing spring-forward minutes are rejected. During a repeated hour, the range runs from the first matching start through the last matching end. Choose a destination folder. Router Logger generates a dated .jsonl.gz filename and numbers repeat exports to preserve previous files. **Open containing folder** in the success dialog opens the selected directory.

The export writes compressed JSON Lines of matching events plus all probes in the period. Timestamps are Unix seconds, latency is milliseconds, null means no reply and -1 means a probe error. Events include sender IP and confirmed identity when known. The permanent history and identity tables are not separately exported. Exports may contain private network identifiers. Keep them private.

The database lives in /var/lib/router-logger/history.sqlite with a 30-day rolling cutoff for raw events and probes by receipt time. Cleanup runs at startup and every five minutes while running. SQLite reuses free pages, so file size may stay constant. Separate exports, old shell logs and system journals are outside retention. No historical logs are imported.

## Diagnostics and ISP reports

With the gateway argument set, open **Diagnostics**. Select the last hour, 24 hours, 7 days or 30 days. Refresh to take a new snapshot. This view ignores the main event filters. **Save ISP report** creates a local text file for that period with availability, latency, jitter, loss, dated interruptions, recurrence and recovery statistics. It omits raw syslog, names, MACs, BSSIDs, public IPs and router counters. Review before sharing. It never sends a report. **Path and MTU** manually runs IPv4 tracepath to 1.1.1.1. If tracepath is absent it tests several packet sizes using ping with fragmentation disabled. An unanswered hop or packet is inconclusive.

The dashboard preserves the raw syslog priority. **Assessed** is a heuristic triage label. A steering request or unanswered steering message starts low, link recovery is informational, link loss and authentication timeouts merit review. Five related messages per minute or a concurrent run of at least three external misses can raise priority. This uses the stored minute, so a rating can change as observations arrive. Event search and severity filters use the original value. For a complete archive, clear filters and select **All levels**. JSONL now also includes assessed on events and diagnostic records with timestamp, diagnostic and values. Keep full exports private.

### What runs

Install curl and iw for HTTPS, public address and Wi-Fi data. Install tracepath for hop information. The normal systemd service runs as the desktop user. Unsupported tools, counters, permissions and protocols can leave data unavailable. No router credentials are needed for the main checks. Omitting the gateway disables the additional polling too.

| Approximate interval | Observations |
|---|---|
| 5 s | Existing pings, default interface throughput, errors, drops, host TCP retransmissions, Wi-Fi BSSID, frequency, signal, noise, SNR, negotiated rates, retries and failures where exposed by iw |
| 15 s | Optional SSH snapshot below. A failed login backs off for five minutes |
| 30 s | System IPv4 lookup of example.com via getent (may be cached), TCP to 1.1.1.1 port 443, verified HTTPS to www.google.com/generate_204 with DNS/TCP/TLS durations and time to first byte, IPv6 ping to 2606:4700:4700::1111, IPv4 modem ping |
| 15 min | Public IPv4 via www.cloudflare.com/cdn-cgi/trace and retry for an unresponsive modem |
| Hourly | **History → Hourly** stores a permanent summary for the last completed observed hour. No backfill for sleeping hours |

The external services receive ordinary requests from your IP. No logs are uploaded. The extra checks use a separate worker pool. Their failures don't count as ping outages. A modem that filters ICMP may never respond. Diagnostic samples are retained for 30 days. Changes to public IP, wireless frequency/BSSID, WAN state and selected process IDs appear under **History → Diagnostics**. Permanent history retains grouped Wi-Fi failures and incident evidence including the first observed time and approximate duration to sustained recovery when known.

External availability uses complete four-target rounds with a router reply and no probe error. One public reply counts as reachable. A run of three or more missed public pairs is grouped until a reply, invalid round or gap over 10 seconds. A gap never counts as recovery. The report estimates recovery from first miss to first reply, while the live monitor waits for three consistent observations. The calendar breakdown is by local day, ISO week and month within the selected range. Percentages are observations, not proof of continuous uptime. Mean spacing uses observed starts and can include monitoring gaps.

Jitter is the mean absolute difference between adjacent valid round-trip times. The baseline is the median of Cloudflare minute medians. Elevated minutes exceed both twice baseline and baseline plus 30 ms. The view compares latency in the highest and lowest fifths of observed traffic (WAN if available, otherwise the local interface). This passive bufferbloat indicator cannot establish saturation or causality. No speed test is run. Device activity counts minutes with a MAC in syslog, not traffic attributable to that device. Wi-Fi counts group similar events within 10 seconds. Recurrence uses rounded minute intervals and local clock times. The logger only sees other clients via forwarded messages.

### Optional settings and ASUS polling

The installer preserves /etc/router-logger/diagnostics.conf. Create it with sudoedit after installation if needed. Set RL_MODEM to an IPv4 address or leave its value empty to disable. For utilization percentages supply your actual downstream/upstream capacity in Mbps. Without capacities you still get measured Mbps.

```ini
RL_MODEM=192.168.100.1
# RL_DOWNLOAD_MBPS=500
# RL_UPLOAD_MBPS=20
# RL_SSH_USER=your_router_account
# RL_SSH_PORT=2222
```

Only enable SSH if you want the service account to have a dedicated router key. Use LAN-only SSH, a restricted account where possible and a separately verified host key. The collector runs a fixed read-only shell script, but any unrestricted key can confer the router account's full access. Do not put passwords or private keys in this repo or the environment file. The service cannot read your home directory.

1. As the desktop user, create a dedicated key with `ssh-keygen -t ed25519 -f "$HOME/.ssh/router-logger"`. Unattended polling requires a key usable without a passphrase. Authorize only the public .pub file on the router, preserving existing keys. Skip this feature if the router cannot support a suitable key.
2. Verify the router host fingerprint independently before accepting it. Test the exact address, port and key interactively. Replace USER and the address below. With a nonstandard port the known_hosts entry includes brackets and the port.
3. Install just the verified host entry and dedicated identity. The following assumes an existing trusted entry in ~/.ssh/known_hosts.

```sh
ssh -o IdentitiesOnly=yes -i "$HOME/.ssh/router-logger" -p 2222 USER@192.168.50.1 'cat /proc/uptime'
sudo install -m600 -o "$(id -un)" "$HOME/.ssh/router-logger" /etc/router-logger/router_key
ssh-keygen -F '[192.168.50.1]:2222' -f "$HOME/.ssh/known_hosts" | sudo tee /etc/router-logger/known_hosts
sudoedit /etc/router-logger/diagnostics.conf
sudo systemctl restart router-logger
```

Uncomment RL_SSH_USER with the real username in that file. Check **Diagnostics → Router SSH** after 15 seconds. Host checking is strict. SSH is disabled when the username is absent. Removing the username and restarting stops polling. Revoke the dedicated key on the router when retiring it.

The allowlist reads /proc, interface counters, thermal zones, selected process IDs and individual ASUS wan0 fields. It never dumps NVRAM. WAN state codes are raw firmware values. Age and expiry estimates assume uptime-relative seconds. Validate against the router UI. CPU and traffic rates require a second sample. NAT table occupancy includes tracked flows, while established IPv4 TCP sockets belong to the router. A changed PID or lower uptime suggests a restart. Clock offset compares the router with the laptop, including some command delay. Missing sensors and model-specific WAN interfaces may leave gaps. No automatic incident-triggered diagnostics run.


## Development and removal

Run `/usr/bin/python3 -m unittest -v` from the checkout. To stop and remove the software while keeping the database:

```sh
sudo systemctl disable --now router-logger.service
sudo rm -f /etc/systemd/system/router-logger.service /etc/router-logger.conf
sudo rm -f /opt/router-logger/{collector,dashboard,analysis_report,diagnostics}.py
sudo rm -f /usr/share/applications/io.github.StarryEyedWanderer.RouterLogger.desktop
sudo rm -f /usr/share/icons/hicolor/scalable/apps/io.github.StarryEyedWanderer.RouterLogger.svg
sudo systemctl daemon-reload
```

Remove the remote log destination and any dedicated firewall rule when retiring the collector.
