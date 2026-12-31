"""UDP syslog and optional reachability checks. No command or HTTP interface."""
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
        CREATE TABLE IF NOT EXISTS heartbeat(id INTEGER PRIMARY KEY, ts REAL, last_packet REAL);
    """)
    return db


def purge(db, now):
    for table in ("events", "probes"):
        db.execute(f"DELETE FROM {table} WHERE ts < ?", (now - KEEP,))
    db.execute("UPDATE heartbeat SET last_packet=NULL WHERE last_packet < ?", (now-KEEP,))


def parse(data, now):
    msg = data.decode("utf-8", "replace").replace("\x00", "").strip()
    match = HEADER.match(msg)
    pri = re.match(r"^<(\d{1,3})>", msg)
    device = MAC.search(msg)
    return (now, LEVELS[int(pri[1]) % 8] if pri else "Unknown",
            match[2] if match else "syslog", device[0].upper() if device else "", msg)


def probe(host):
    result = subprocess.run(["ping", "-n", "-c", "1", "-W", "2", host],
                            capture_output=True, env={**os.environ, "LC_ALL": "C"})
    ms = re.search(rb"time[=<]([\d.]+)", result.stdout)
    if result.returncode == 0 and ms:
        return float(ms[1])
    return None if result.returncode == 1 else -1


def condition(values):
    if -1 in values:
        return "Probe error"
    if values[0] is None:
        return "Router unreachable" if values[2:] == [None, None] else "Router ping missed"
    if values[2:] == [None, None]:
        return "External targets unreachable"
    return "Online"


class Monitor:
    def __init__(self):
        self.last = self.pending = None
        self.count = 0
        self.previous = 0

    def record(self, db, ts, values):
        db.executemany("INSERT OR REPLACE INTO probes VALUES (?,?,?)",
                       [(ts, label, value) for label, value in zip(LABELS, values)])
        if ts - self.previous > 25:
            self.last = self.pending = None
        self.previous = ts
        state = condition(values)
        self.count = self.count + 1 if state == self.pending else 1
        self.pending = state
        if self.count >= 3 and state != self.last:
            level = "Notice" if state == "Online" else "Warning"
            db.execute("INSERT INTO events VALUES (?,?,?,?,?)",
                       (ts, level, "monitor", "", state + " · three consecutive checks"))
            self.last = state


def collect(db, sock, router, targets, stop=lambda: False):
    sock.settimeout(0.25)
    monitor = Monitor()
    batch = []
    last_packet = None
    next_flush = next_check = next_cleanup = 0
    futures = []
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        while not stop():
            try:
                data, addr = sock.recvfrom(65535)
                if addr[0] == router:
                    last_packet = time.time()
                    batch.append(parse(data, last_packet))
            except socket.timeout:
                pass
            now = time.time()
            if targets and not futures and now >= next_check:
                started = int(now)
                futures = [pool.submit(probe, target) for target in targets]
                next_check = now + 5
            if now < next_flush and len(batch) < 256:
                continue
            with db:
                if futures and all(f.done() for f in futures):
                    monitor.record(db, started, [f.result() for f in futures])
                    futures = []
                db.executemany("INSERT INTO events VALUES (?,?,?,?,?)", batch)
                db.execute("INSERT OR REPLACE INTO heartbeat VALUES (1,?,?)", (now,last_packet))
                if now >= next_cleanup:
                    purge(db, now)
                    next_cleanup = now + 300
            batch.clear()
            next_flush = now + 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--router", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--gateway", type=ipaddress.IPv4Address)
    parser.add_argument("--port", type=int, default=5514)
    args = parser.parse_args()
    router = str(args.router)
    targets = [router, str(args.gateway), "1.1.1.1", "8.8.8.8"] if args.gateway else []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("", args.port))
        collect(database(DB), sock, router, targets)


if __name__ == "__main__":
    main()
