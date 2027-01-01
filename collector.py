"""UDP syslog and optional reachability checks. No command or HTTP interface."""
import diagnostics
import analysis_report as analysis
import argparse
import concurrent.futures
import ipaddress
import os
import re
import socket
import sqlite3
import subprocess
import time
from pathlib import Path

DB = Path("/var/lib/router-logger/history.sqlite")
KEEP = 30 * 86400
LEVELS = ("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug")
MAC = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b")
HEADER = re.compile(r"^(?:<(\d{1,3})>)?(?:\w{3}\s+\d+ \d+:\d+:\d+ \S+ )?([\w.-]+)(?:\[\d+\])?:")
LABELS = ("Router", "ISP gateway", "Cloudflare", "Google")


def database(path):
    db = sqlite3.connect(path, timeout=10)
    db.executescript("""
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        CREATE TABLE IF NOT EXISTS events(
            ts REAL, level TEXT, source TEXT, device TEXT, message TEXT);
        CREATE INDEX IF NOT EXISTS by_time ON events(ts);
        CREATE TABLE IF NOT EXISTS probes(
            ts INTEGER, target TEXT, latency REAL, PRIMARY KEY(ts,target)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS metrics(
            ts INTEGER, name TEXT, data TEXT, PRIMARY KEY(ts,name)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS metric_time ON metrics(name,ts);
        CREATE TABLE IF NOT EXISTS runtime(id INTEGER PRIMARY KEY, boot TEXT);
        CREATE TABLE IF NOT EXISTS heartbeat(id INTEGER PRIMARY KEY, ts REAL, last_packet REAL);
        CREATE TABLE IF NOT EXISTS identities(
            mac TEXT PRIMARY KEY, name TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS history(
            id INTEGER PRIMARY KEY, ts REAL, kind TEXT, summary TEXT,
            last REAL, occurrences INTEGER DEFAULT 1, topic TEXT);
        CREATE INDEX IF NOT EXISTS history_time ON history(kind,ts);
        CREATE INDEX IF NOT EXISTS by_topic ON history(topic,last);
    """)
    if "sender" not in {row[1] for row in db.execute("PRAGMA table_info(events)")}:
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("ALTER TABLE events ADD COLUMN sender TEXT NOT NULL DEFAULT ''")
            # Existing collector installations accepted only router syslog.
            # Preserve summaries once, during the same transaction as the migration.
            for row in db.execute("""
                    SELECT ts,level,source,device,message,sender FROM events
                    WHERE ts>=? AND (message LIKE '%4-way handshake timeout%'
                        OR (source='kernel' AND message LIKE '%link %')
                        OR source='monitor') ORDER BY ts,rowid
                    """, (time.time()-KEEP,)):
                summarize(db, row)
    return db


def purge(db, now):
    for table in ("events", "probes", "metrics"):
        db.execute(f"DELETE FROM {table} WHERE ts < ?", (now - KEEP,))
    db.execute("UPDATE heartbeat SET last_packet=NULL WHERE last_packet < ?", (now-KEEP,))


def parse(data, now):
    msg = data.decode("utf-8", "replace").replace("\x00", "").strip()
    match = HEADER.match(msg)
    pri = re.match(r"^<(\d{1,3})>", msg)
    device = MAC.search(msg)
    return (now, LEVELS[int(pri[1]) % 8] if pri else "Unknown",
            match[2] if match else "syslog", device[0].upper() if device else "", msg)


def log_entry(db, ts, kind, summary, topic=None):
    db.execute("INSERT INTO history(ts,kind,summary,last,topic) VALUES (?,?,?,?,?)",
               (ts, kind, summary, ts, topic))


LINK = re.compile(r"\b(eth[0-9]+)\b[^\n]{0,180}?\blink (up|down)\b", re.I)


def record_batch(db, batch):
    db.executemany("INSERT INTO events(ts,level,source,device,message,sender) "
                   "VALUES (?,?,?,?,?,?)", batch)
    for row in batch:
        summarize(db, row)


def summarize(db, row):
    ts, _, source, device, msg, sender = row
    if not sender and source == "monitor":
        state = msg.split(" · ")[0]
        if state in ("Router unreachable", "Router ping missed", "External targets unreachable", "Probe error"):
            log_entry(db, ts, "Incident", state)
        return
    sender = sender or "Router"
    kind = analysis.category(source,msg)
    if kind in ("group key failure","steering unanswered","possible process crash","channel change"):
        summary = f"{sender} · {device or source} · {kind}"
    elif device and "4-way handshake timeout" in msg.lower():
        summary = f"{sender} · {device} · Wi-Fi handshake timeout"
    elif source == "kernel" and (match := LINK.search(msg)):
        summary = f"{sender} · {match[1]} link {match[2].lower()}"
        log_entry(db, ts, "Link", summary)
        return
    else:
        return
    # Group repeated reports without retaining raw packet text indefinitely.
    updated = db.execute(
        "UPDATE history SET last=?, occurrences=occurrences+1 WHERE id=("
        "SELECT id FROM history WHERE topic=? AND last BETWEEN ? AND ? "
        "ORDER BY last DESC LIMIT 1)", (ts, summary, ts-60, ts))
    if not updated.rowcount:
        log_entry(db, ts, "Incident", summary, summary)


def probe(host):
    try:
        result = subprocess.run(["ping", "-n", "-c", "1", "-W", "2", host], timeout=4,
                                capture_output=True, env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return -1
    ms = re.search(rb"time[=<]([\d.]+)", result.stdout)
    if result.returncode == 0 and ms:
        return float(ms[1])
    return None if result.returncode == 1 else -1


def monitor_event(db, ts, kind, message, warning=False, permanent=True):
    db.execute("INSERT INTO events(ts,level,source,device,message) VALUES (?,?,?,?,?)",
               (ts, "Warning" if warning else "Notice", "monitor", "", message))
    if permanent:
        log_entry(db, ts, kind, message)


def condition(values, local=None):
    router, gateway, cloudflare, google = values
    if local and not any(v is not None and v >= 0 for v in values[2:]):
        return local
    if -1 in values:
        return "Probe error"
    if cloudflare is None and google is None:
        if router is None:
            return "Router unreachable" if gateway is None else "Mixed ping failures"
        if gateway is None:
            return "Possible ISP connectivity loss"
        return "External targets unreachable"
    if router is None:
        return "Router ping missed"
    return "Online"


def network_state(routes=Path("/proc/net/route"), devices=Path("/sys/class/net")):
    """Observe Wi-Fi carrier independently of the active IPv4 default route."""
    links = {}
    try:
        interfaces = list(devices.iterdir())
    except OSError:
        interfaces = []
    for path in interfaces:
        if not ((path / "wireless").exists() or (path / "phy80211").exists()):
            continue
        try:
            links[path.name] = (path / "carrier").read_text().strip() == "1"
        except OSError:
            try:
                if (path / "operstate").read_text().strip() == "down":
                    links[path.name] = False
            except OSError:
                pass
    try:
        rows = [line.split() for line in routes.read_text().splitlines()[1:]]
        defaults = [(int(r[6]), r[0]) for r in rows if len(r) >= 8 and
                    r[1] == r[7] == "00000000" and int(r[3], 16) & 1]
    except (OSError, ValueError):
        return links, None
    return links, min(defaults)[1] if defaults else ""


def startup(db, now, boot_id):
    previous = db.execute("SELECT ts,last_packet FROM heartbeat WHERE id=1").fetchone()
    prior = db.execute("SELECT boot FROM runtime WHERE id=1").fetchone()
    if previous:
        message = "Collector restarted"
        if prior and prior[0] and boot_id and prior[0] != boot_id:
            message += " after computer reboot"
        gap = round(now-previous[0])
        if gap > 2:
            message += f" · {gap}s since last heartbeat · connectivity unknown during gap"
        monitor_event(db, now, "Collector", message)
    else:
        monitor_event(db, now, "Collector", "Collector started")
    db.execute("INSERT OR REPLACE INTO runtime VALUES (1,?)", (boot_id,))
    last = previous[1] if previous else None
    db.execute("INSERT OR REPLACE INTO heartbeat VALUES (1,?,?)", (now, last))
    return last


class Host:
    def __init__(self):
        self.previous = None
        self.links = {}
        self.route = None
        self.local = None

    def observe(self, db, now, boot, awake, links, route):
        # Linux BOOTTIME includes suspend, MONOTONIC excludes it. Wall-clock
        # changes alone must never turn into a suspension or an ISP incident.
        reset = False
        if self.previous:
            old_boot, old_awake = self.previous
            elapsed = boot - old_boot
            slept = elapsed - (awake - old_awake)
            if slept >= 1:
                monitor_event(db, now-slept, "Sleep", "Computer suspended · estimated start")
                monitor_event(db, now, "Resume",
                              f"Computer resumed · {round(slept)}s asleep · connectivity unknown during sleep")
                reset = True
            elif elapsed > 25:
                monitor_event(db, now, "Gap", f"Monitoring gap · {round(elapsed)}s · cause unknown", True)
                reset = True
        self.previous = boot, awake
        for name, up in links.items():
            if name in self.links and self.links[name] != up:
                action = "reconnected" if up else "disconnected"
                monitor_event(db, now, "Wi-Fi", f"Wi-Fi {action} · {name}", not up)
        self.links.update(links)
        if route:
            self.route = route
        old = self.local
        self.local = None
        if route == "":
            self.local = "Local IPv4 route unavailable"
        if route is not None and links.get(self.route) is False:
            self.local = "Wi-Fi disconnected"
        return reset or old != self.local


class Monitor:
    def __init__(self):
        self.outage = None
        self.last = self.pending = None
        self.count = 0
        self.previous = 0

    def reset_checks(self):
        # Keep the last confirmed state so that a later recovery is recorded.
        self.outage = None
        self.pending = None
        self.previous = self.count = 0

    def record(self, db, ts, values, local=None):
        db.executemany("INSERT OR REPLACE INTO probes VALUES (?,?,?)",
                       [(ts, label, value) for label, value in zip(LABELS, values)])
        if self.previous and ts - self.previous > 25:
            self.reset_checks()
        self.previous = ts
        state = condition(values, local)
        self.count = self.count + 1 if state == self.pending else 1
        if self.count == 1:
            self.since = ts
        self.pending = state
        if self.count >= 3 and state != self.last:
            detail = {
                "Possible ISP connectivity loss": "router replied, gateway and both public targets missed",
                "Router unreachable": "all four pings missed",
                "External targets unreachable": "gateway replied, both public targets missed",
                "Mixed ping failures": "gateway replied, router and public targets missed",
            }.get(state)
            message = state + " · three consecutive checks"
            if detail:
                message += " · " + detail
            if state == "Online" and self.last:
                message += " · recovered from " + self.last
                if self.outage is not None:
                    message += f" · ~{self.since-self.outage}s to sustained recovery"
                self.outage = None
            elif state != "Online":
                if self.outage is None:
                    self.outage = self.since
                message += f" · first observed {time.strftime('%H:%M:%S',time.localtime(self.since))}"
            monitor_event(db, ts, "Recovery" if state == "Online" else "Incident", message,
                          warning=state != "Online", permanent=state != "Online" or self.last is not None)
            self.last = state


def collect(db, sock, router, targets, stop=lambda: False, extra=()):
    allowed = {router, *extra}
    sock.settimeout(0.25)
    monitor = Monitor()
    batch = []
    host = Host()
    try:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        boot_id = None
    with db:
        last_packet = startup(db, time.time(), boot_id)
    next_flush = next_check = next_cleanup = 0
    futures = []
    hour = None
    with (concurrent.futures.ThreadPoolExecutor(4) as pool,
          concurrent.futures.ThreadPoolExecutor(8) as background):
        scheduler = diagnostics.Scheduler(background,router) if targets else None
        while not stop():
            try:
                data, addr = sock.recvfrom(65535)
                if addr[0] in allowed:
                    last_packet = time.time()
                    batch.append((*parse(data, last_packet), addr[0]))
            except socket.timeout:
                pass
            now = time.time()
            boot = time.clock_gettime(time.CLOCK_BOOTTIME)
            if boot < next_flush and len(batch) < 256:
                continue
            with db:
                links, route = network_state()
                reset = host.observe(db, now, boot, time.monotonic(), links, route)
                if scheduler:
                    scheduler.tick(db,now,boot,links,route,reset)
                if reset:
                    # Discard checks spanning a sleep or local link transition.
                    futures = []
                    monitor.reset_checks()
                    next_check = boot
                if futures and all(f.done() for f in futures):
                    monitor.record(db, started, [f.result() for f in futures], host.local)
                    futures = []
                if targets and not futures and boot >= next_check:
                    started = int(now)
                    futures = [pool.submit(probe, target) for target in targets]
                    next_check = boot + 5
                record_batch(db, batch)
                boundary = int(now-12)//3600*3600
                if targets and boundary != hour:
                    hour = boundary
                    if not db.execute("SELECT 1 FROM history WHERE topic='hour' AND ts=?", (hour,)).fetchone():
                        summary = analysis.hourly(db,hour)
                        if summary:
                            log_entry(db,hour,"Hourly",summary,"hour")
                db.execute("INSERT OR REPLACE INTO heartbeat VALUES (1,?,?)", (now,last_packet))
                if boot >= next_cleanup:
                    purge(db, now)
                    next_cleanup = boot + 300
            batch.clear()
            next_flush = boot + 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--router", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--gateway", type=ipaddress.IPv4Address)
    parser.add_argument("--sender", type=ipaddress.IPv4Address, action="append", default=[])
    parser.add_argument("--port", type=int, default=5514)
    args = parser.parse_args()
    router = str(args.router)
    targets = [router, str(args.gateway), "1.1.1.1", "8.8.8.8"] if args.gateway else []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("", args.port))
        db = database(DB)
        extra = sorted(set(map(str, args.sender)) - {router})
        config = f"Router {router} · gateway {args.gateway or 'off'} · UDP {args.port} · extra senders {', '.join(extra) or 'none'}"
        with db:
            previous = db.execute("SELECT summary FROM history WHERE topic='collector' "
                                  "ORDER BY id DESC LIMIT 1").fetchone()
            if previous != (config,):
                log_entry(db, time.time(), "Configuration", config, "collector")
        collect(db, sock, router, targets, extra=extra)


if __name__ == "__main__":
    main()
