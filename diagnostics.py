"""Bounded, independent diagnostics for the local machine and its configured router."""
import concurrent.futures
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time


def run(*args, timeout=5, stdin=None):
    return subprocess.run(args, input=stdin, text=True, errors="replace", capture_output=True,
                          timeout=timeout, env={**os.environ, "LC_ALL": "C"})


def safe(job):
    try:
        return job()
    except FileNotFoundError as exc:
        return {"status": f"Missing {exc.filename}"}
    except (TimeoutError, subprocess.TimeoutExpired):
        return {"status": "Timeout"}
    except (OSError, ValueError, IndexError, KeyError, subprocess.SubprocessError) as exc:
        return {"status": type(exc).__name__}


def dns():
    start = time.monotonic()
    result = run("getent", "ahostsv4", "example.com")
    return ({"resolver ms": round(1000*(time.monotonic()-start), 2)}
            if result.returncode == 0 and result.stdout else {"status": "Lookup failed"})


def tcp():
    start = time.monotonic()
    with socket.create_connection(("1.1.1.1", 443), timeout=4):
        return {"connect ms": round(1000*(time.monotonic()-start), 2)}


def web():
    result = run("curl", "-q", "-4", "--noproxy", "*", "-sS", "-o", "/dev/null",
                 "--max-time", "8", "-w",
                 "%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer}",
                 "https://www.google.com/generate_204", timeout=10)
    if result.returncode:
        return {"status": f"curl error {result.returncode}"}
    code, lookup, connect, tls, first = result.stdout.split()
    return {"status": "OK" if code == "204" else "Unexpected HTTP "+code,
            "HTTP": int(code), "DNS ms": round(float(lookup)*1000, 2),
            "TCP ms": round((float(connect)-float(lookup))*1000, 2),
            "TLS ms": round((float(tls)-float(connect))*1000, 2),
            "first byte ms": round(float(first)*1000, 2)}


def public_ip():
    r = run("curl", "-q", "-4", "--noproxy", "*", "-fsS", "--max-time", "6",
            "--max-filesize", "4096", "https://www.cloudflare.com/cdn-cgi/trace", timeout=8)
    for line in r.stdout.splitlines():
        if not r.returncode and line.startswith("ip="):
            return {"IPv4": str(ipaddress.IPv4Address(line[3:]))}
    return {"status": "Address unavailable"}


def echo(host):
    r = run("ping", "-n", "-c", "1", "-W", "2", host)
    hit = re.search(r"time[=<]([\d.]+)", r.stdout)
    if hit and not r.returncode:
        return {"reply ms": float(hit[1])}
    return {"status": "No reply" if r.returncode == 1 else "Unavailable"}


def path_test():
    # Explicit dashboard action only. No automatic incident-triggered traffic.
    try:
        result = run("tracepath", "-4", "-n", "-m", "24", "1.1.1.1", timeout=65)
    except FileNotFoundError:
        notes = ["Install tracepath to see hops. IPv4 packet sizes with fragmentation disabled:"]
        for size in (1500,1492,1450,1400,1280):
            r = run("ping","-4","-M","do","-c","1","-W","2","-s",str(size-28),"1.1.1.1")
            if not r.returncode:
                notes.append(f"{size} bytes replied. The path supports at least this size.")
                break
            notes.append(f"{size} bytes unconfirmed. Filtering or loss is possible.")
        return {"Path and MTU":"\n".join(notes)}
    return {"Path and MTU": (result.stdout or result.stderr).strip()[:6000],
            "exit": result.returncode}


def numbers(text, spec):
    data = {}
    for key, pattern in spec.items():
        match = re.search(pattern, text, re.M)
        if match:
            data[key] = float(match[1])
    return data


def wifi(link, station, survey):
    result = numbers(link+"\n"+station, {
        "RSSI dBm": r"signal:\s*(-?\d+)", "frequency MHz": r"freq:\s*([\d.]+)",
        "TX Mbps": r"tx bitrate:\s*([\d.]+)", "RX Mbps": r"rx bitrate:\s*([\d.]+)",
        "TX retries": r"tx retries:\s*(\d+)", "TX failed": r"tx failed:\s*(\d+)"})
    bssid = re.search(r"Connected to ([0-9a-fA-F:]{17})", link)
    if bssid:
        result["BSSID"] = bssid[1]
    for block in survey.split("Survey data"):
        if "[in use]" in block:
            result.update(numbers(block, {"noise dBm": r"noise:\s*(-?\d+)"}))
    if "RSSI dBm" in result and "noise dBm" in result:
        result["SNR dB"] = result["RSSI dBm"]-result["noise dBm"]
    return result or {"status": "Disconnected or unavailable"}


def radio(name):
    return wifi(*(run("iw", "dev", name, *args, timeout=2).stdout for args in
                  [("link",), ("station","dump"), ("survey","dump")]))


def host_stats(interface):
    data = {"interface": interface or "No default route"}
    if interface:
        root = Path("/sys/class/net") / interface
        for key in ("rx_bytes","tx_bytes","rx_errors","tx_errors","rx_dropped","tx_dropped"):
            try:
                data[key] = int((root/"statistics"/key).read_text())
            except (ValueError, OSError):
                pass
    lines = [l.split() for l in Path("/proc/net/snmp").read_text().splitlines() if l.startswith("Tcp:")]
    if len(lines) == 2:
        data["TCP retransmits"] = int(dict(zip(*lines))["RetransSegs"])
    return data


# Static allowlist. Never copy a configuration dump, connection list or process arguments.
ROUTER_SCRIPT = """
for key in wan0_state_t wan0_ipaddr wan0_gateway wan0_lease wan0_expires wan0_uptime wan0_sbstate_t wan0_ifname; do
    echo "$key=$(nvram get "$key")"
done
echo "tcp_connections=$(awk '$4=="01" {n++} END {print n+0}' /proc/net/tcp)"
echo "uptime=$(cut -d. -f1 /proc/uptime)"
head -1 /proc/stat
grep -E '^(MemTotal|MemAvailable|MemFree|Buffers|Cached):' /proc/meminfo
cat /proc/net/dev
for key in nf_conntrack_count nf_conntrack_max; do
    echo "$key=$(cat /proc/sys/net/netfilter/$key)"
done
for zone in /sys/class/thermal/thermal_zone*; do
    [ -r "$zone/temp" ] && echo "${zone##*/}=$(cat "$zone/temp")"
done
for dev in /sys/class/net/eth*; do
    echo "${dev##*/}_link=$(cat "$dev/operstate")"
    echo "${dev##*/}_speed=$(cat "$dev/speed")"
done
for proc in dnsmasq httpd hostapd; do echo "$proc=$(pidof "$proc")"; done
date +clock=%s
"""


def parse_router(text):
    data = {}
    for line in text.splitlines():
        if line.startswith("cpu "):
            cpu = list(map(int, line.split()[1:9]))
            data.update(cpu_total=sum(cpu), cpu_idle=sum(cpu[3:5]))
        elif "=" in line:
            key, value = line.split("=", 1)
            if not value or not re.fullmatch(r"wan0_\w+|tcp_connections|uptime|clock|nf_conntrack_(count|max)|thermal_zone\d+|eth\d+_(link|speed)|dnsmasq|httpd|hostapd", key):
                continue
            if key in ("clock","uptime","nf_conntrack_count","nf_conntrack_max") and not value.isdigit():
                continue
            if key.startswith("thermal") and value.isdigit():
                data[key+" °C"] = int(value)/1000
            else:
                data[key] = int(value) if value.isdigit() else value[:80]
        elif re.match(r"^(MemTotal|MemAvailable|MemFree|Buffers|Cached):", line):
            data[line.split(":")[0]] = int(line.split()[1])
        elif ":" in line:
            dev, raw = line.strip().split(":", 1)
            if dev == data.get("wan0_ifname") or re.fullmatch(r"eth\d+|br0", dev):
                vals = raw.split()
                if len(vals) >= 16:
                    for i, field in enumerate(("rx_bytes","rx_errors","rx_dropped","tx_bytes","tx_errors","tx_dropped")):
                        data[dev+" "+field] = int(vals[(0,2,3,8,10,11)[i]])
    if isinstance(data.get("uptime"),int):
        for key, label, direction in (("wan0_uptime","WAN age estimate s",-1),
                                      ("wan0_expires","lease remaining estimate s",1)):
            if isinstance(data.get(key),int) and 0 < data[key] < 1_000_000_000:
                seconds = direction*(data[key]-data["uptime"])
                if seconds >= 0:
                    data[label] = seconds
    if data.get("MemTotal"):
        free = data.get("MemAvailable", sum(data.get(k,0) for k in ("MemFree","Buffers","Cached")))
        data["RAM used %"] = round(100*(1-free/data["MemTotal"]), 1)
    if data.get("nf_conntrack_max") and "nf_conntrack_count" in data:
        data["NAT table %"] = round(100*data["nf_conntrack_count"]/data["nf_conntrack_max"], 2)
    if "clock" in data:
        data["clock offset s"] = data["clock"]-int(time.time())
    return data if "uptime" in data or "cpu_total" in data else {"status":"No supported counters"}


def router_stats(router, username, port):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", username) or not 1 <= int(port) <= 65535:
        return {"status":"Invalid SSH settings"}
    r = run("ssh", "-F", "/dev/null", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oStrictHostKeyChecking=yes", "-oConnectTimeout=4",
            "-oUserKnownHostsFile=/etc/router-logger/known_hosts",
            "-i", "/etc/router-logger/router_key", "-p", str(port), "-l", username,
            str(ipaddress.IPv4Address(router)), "sh", stdin=ROUTER_SCRIPT, timeout=10)
    return parse_router(r.stdout) if not r.returncode else {"status":f"SSH exit {r.returncode}"}


def derive(data, old, elapsed):
    if elapsed <= 0 or elapsed > 60 or data.get("interface") != old.get("interface"):
        return
    if data.get("uptime", 0) < old.get("uptime", 0):
        return
    for key, val in list(data.items()):
        if key not in old or not isinstance(val, (float,int)) or not isinstance(old[key],(float,int)):
            continue
        delta = val-old[key]
        if delta < 0:
            continue
        if key.endswith("_bytes"):
            data[key[:-6]+" Mbps"] = round(delta*8/elapsed/1e6, 4)
        if key.endswith(("_errors","_dropped","retries","failed","retransmits")):
            data[key+" delta"] = delta
    if all(k in d for k in ("cpu_total","cpu_idle") for d in (old,data)):
        total = data["cpu_total"]-old["cpu_total"]
        if total > 0:
            data["CPU %"] = round(100*(1-(data["cpu_idle"]-old["cpu_idle"])/total), 1)
    for field, env in [("rx","DOWNLOAD"),("tx","UPLOAD")]:
        capacity = os.getenv("RL_"+env+"_MBPS","")
        key = (data["wan0_ifname"]+" " if "wan0_ifname" in data else "")+field+" Mbps"
        if re.fullmatch(r"\d+(\.\d+)?", capacity) and float(capacity)>0 and key in data:
            data[field+" utilization %"] = round(data[key]*100/float(capacity), 2)


class Scheduler:
    def __init__(self, pool, router):
        self.pool, self.router = pool, router
        self.pending, self.due, self.last = {}, {}, {}
        self.jobs = {"DNS": (30,dns), "TCP": (30,tcp), "HTTPS": (30,web),
                     "IPv6": (30,lambda: echo("2606:4700:4700::1111")),
                     "Public IP": (900,public_ip)}
        modem = os.getenv("RL_MODEM","192.168.100.1")
        if modem:
            self.jobs["Modem"] = (30,lambda: echo(str(ipaddress.IPv4Address(modem))))
        user = os.getenv("RL_SSH_USER")
        if user:
            self.jobs["Router SSH"] = (15,lambda: router_stats(router,user,os.getenv("RL_SSH_PORT","2222")))

    def store(self, db, stamp, name, data):
        if name not in self.last:
            row = db.execute("SELECT ts,data FROM metrics WHERE name=? ORDER BY ts DESC LIMIT 1",
                             (name,)).fetchone()
            self.last[name] = (row[0],json.loads(row[1])) if row else (0,{})
        prev, old = self.last[name]
        derive(data,old,stamp-prev)
        changes = []
        for key in ("IPv4","BSSID","frequency MHz","interface","wan0_state_t","wan0_ipaddr",
                    "wan0_gateway","wan0_lease","dnsmasq","hostapd","httpd"):
            if key in data and key in old and data[key]!=old[key]:
                changes.append(key+" changed")
        if "wan0_expires" in old and "wan0_expires" in data and old["wan0_expires"]!=data["wan0_expires"]:
            changes.append("WAN lease expiry changed")
        if "uptime" in data and data["uptime"] < old.get("uptime",0):
            changes.append("router reboot inferred")
        if changes:
            summary = name+" · "+", ".join(changes)
            db.execute("INSERT INTO history(ts,last,kind,summary) VALUES (?,?,'Diagnostic',?)",
                       (stamp,stamp,summary))
        if data.get("status","OK")=="OK":
            self.last[name] = stamp,data
        db.execute("INSERT OR REPLACE INTO metrics VALUES (?,?,?)",(stamp,name,json.dumps(data)))

    def tick(self, db, now, boot, links, route, reset):
        if reset:
            for _, job in self.pending.values():
                job.cancel()
            self.pending.clear()
            self.due.clear()
            self.last.clear()
        jobs = dict(self.jobs)
        jobs["Local"] = (5,lambda: host_stats(route))
        for dev in links:
            jobs["Wi-Fi "+dev] = (5,lambda dev=dev: radio(dev))
        for name,(stamp,job) in list(self.pending.items()):
            if job.done():
                data = job.result()
                self.store(db,stamp,name,data)
                if name=="Modem" and "reply ms" not in data:
                    self.due[name] = boot+900
                if name=="Router SSH" and "status" in data:
                    self.due[name] = boot+300
                del self.pending[name]
        for name,(interval,job) in jobs.items():
            if name not in self.pending and boot>=self.due.get(name,0):
                self.pending[name] = (int(now),self.pool.submit(safe,job))
                self.due[name] = boot+interval

