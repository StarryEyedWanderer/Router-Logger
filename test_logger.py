import gzip
import json
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import collector as c
import dashboard as ui


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "test.sqlite"
        self.db = c.database(self.path)
        self.addCleanup(self.db.close)

    def test_udp(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            for addr, data in [("127.0.0.2", b"ignore"), ("127.0.0.3", b"<14>lpr: ready"),
                               ("127.0.0.1", b"<13>Jan  1 10:11:12 ap wifi: 02:00:00:00:00:01 hello")]:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.bind((addr, 0))
                    sender.sendto(data, sock.getsockname())
            deadline = time.monotonic()+1.5
            c.collect(self.db, sock, "127.0.0.1", [], lambda: time.monotonic()>deadline, extra=["127.0.0.3"])
        self.assertEqual(self.db.execute("SELECT level,source,device FROM events WHERE sender!=''").fetchall(),
                         [("Info","lpr",""),("Notice","wifi","02:00:00:00:00:01")])

    def test_transition(self):
        mon = c.Monitor()
        for i in range(9):
            mon.record(self.db, 100+i*5, [1,2,None,None] if i<6 else [1,2,3,4])
        self.assertEqual(self.db.execute("SELECT level FROM events ORDER BY ts").fetchall(),
                         [("Warning",),("Notice",)])
        c.purge(self.db, c.KEEP+150)
        for table in ["events","probes"]:
            self.assertFalse(self.db.execute("SELECT * FROM "+table).fetchall())

    def test_search_export(self):
        with self.db:
            self.db.executemany("INSERT INTO events(ts,level,source,device,message) VALUES (?,?,?,?,?)",
                                [c.parse(b"<12>test: Hi", time.time()) for _ in range(3)])
        filters = ("hi","Warning",3600,False)
        rows = ui.events(self.db, filters).fetchall()
        self.assertEqual(len(rows),3)
        self.assertEqual(len(list(ui.events(self.db, filters, (rows[0][1],rows[0][0])))),2)
        with patch.object(ui,"DB",self.path):
            now = time.time()
            path, _ = ui.export(self.path.parent,filters,(now-3600,now))
            with gzip.open(path) as report:
                self.assertEqual(len([json.loads(line) for line in report]),3)

    def test_probe(self):
        with patch("collector.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"ttl=64 time=1.85 ms"
            self.assertEqual(c.probe("127.0.0.1"),1.85)
            run.return_value.returncode = 1
            self.assertIsNone(c.probe("127.0.0.1"))
            run.return_value.returncode = 2
            self.assertEqual(c.probe("127.0.0.1"),-1)

    def test_minute_export(self):
        a, b = ui.minute_range("2026-12-31 23:59", "2027-01-01 00:00")
        self.assertEqual(b-a, 120)
        self.assertEqual(ui.minute_range("2026-12-31 23:59", "2026-12-31 23:59"), (a,a+60))
        with self.assertRaises(ValueError):
            ui.minute_range("2027-01-01 00:00", "2026-12-31 23:59")
        with self.assertRaises(ValueError):
            ui.local_minute("2026-02-30 12:59")
        with self.db:
            for ts in (a-1,a,b-1,b):
                self.db.execute("INSERT INTO probes VALUES (?,?,?)", (ts,"Router",None))
            c.record_batch(self.db, [(*c.parse(b"<12>test: Hit", ts),"192.0.2.1")
                                     for ts in (a-0.01,a,b-0.001,b)])
            c.record_batch(self.db, [(*c.parse(b"<12>test: Other", a),"192.0.2.1")])
        path = self.path.parent/"folder #1"/"range.gz"
        path.parent.mkdir()
        self.assertTrue(ui.folder_uri(path).endswith("folder%20%231"))
        with patch.object(ui,"DB",self.path):
            folder = path.parent
            path, counts = ui.export(folder,("hit","Warning",1,False),(a,b))
            self.assertEqual(counts,(2,2))
            self.assertEqual(path.name, "router-logger-20261231-2359_to_20270101-0000.jsonl.gz")
            with gzip.open(path) as f:
                rows = [json.loads(line) for line in f]
            self.assertEqual([row["timestamp"] for row in rows],[b-0.001,a,a,b-1])
            self.assertEqual(rows[0]["sender"],"192.0.2.1")
            saved = path.read_bytes()
            with patch("dashboard.json.dumps",side_effect=OSError("full")), self.assertRaises(OSError):
                ui.export(folder,("","",1,False),(a,b))
            self.assertEqual(path.read_bytes(),saved)
            self.assertEqual(list(path.parent.iterdir()),[path])

    def test_dst(self):
        import os
        try:
            with patch.dict(os.environ, TZ="America/New_York"):
                time.tzset()
                with self.assertRaises(ValueError):
                    ui.local_minute("2026-03-08 02:10")
                a,b = ui.minute_range("2026-11-01 01:15","2026-11-01 01:15")
                self.assertEqual(b-a,3660)
        finally:
            time.tzset()

    def test_migration_and_retention(self):
        import sqlite3
        old = self.path.with_name("old.db")
        with sqlite3.connect(old) as db:
            db.execute("CREATE TABLE events(ts REAL,level TEXT,source TEXT,device TEXT,message TEXT)")
            db.execute("INSERT INTO events VALUES(10,'Info','app','','old')")
            db.execute("INSERT INTO events VALUES(?, 'Critical','kernel','','eth6 Link UP')",
                       (time.time()-1,))
        db.close()
        db = c.database(old)
        db.close()
        db = c.database(old)
        self.assertEqual(db.execute("SELECT kind FROM history").fetchall(), [("Link",)])
        db.execute("DELETE FROM history")
        db.execute("DELETE FROM events WHERE source='kernel'")
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT message,sender FROM events").fetchone(),("old",""))
        mac = "02:00:00:00:00:01"
        db.execute("INSERT INTO identities VALUES (?,?)",(mac,"Printer"))
        packet = f"<13>wifi: {mac} 4-way handshake timeout".encode()
        c.record_batch(db,[(*c.parse(packet, t),"192.0.2.1") for t in (12,16,80)])
        c.record_batch(db,[(*c.parse(b"<10>kernel: eth6 (test) Link DOWN.",81),"192.0.2.1")])
        c.log_entry(db,90,"Configuration","Changed printer settings")
        with patch("dashboard.time.time",return_value=100):
            self.assertEqual(len(list(ui.events(db,("printer","",100,False)))),3)
        c.purge(db,c.KEEP+101)
        self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone(),(0,))
        self.assertEqual(db.execute("SELECT kind,occurrences FROM history ORDER BY id").fetchall(),
                         [("Incident",2),("Incident",1),("Link",1),("Configuration",1)])
        self.assertEqual(db.execute("SELECT name FROM identities").fetchone(),("Printer",))

    def test_repeat_export_never_replaces_documents(self):
        folder = self.path.parent
        pdf = folder / "document.pdf"
        pdf.write_bytes(b"%PDF-1.7")
        args = (("", "", 60, False), ui.minute_range("2026-12-31 08:33","2026-12-31 08:33"))
        with patch.object(ui, "DB", self.path):
            with self.assertRaises(NotADirectoryError):
                ui.export(pdf, *args)
            first, _ = ui.export(folder, *args)
            first.write_bytes(b"earlier export")
            second, _ = ui.export(folder, *args)
            with patch("dashboard.os.link",side_effect=OSError("unsupported")):
                third, _ = ui.export(folder, *args)
                self.assertTrue(third.name.endswith("-3.jsonl.gz"))
                with gzip.open(third) as f:
                    self.assertEqual(f.read(), b"")
            self.assertTrue(second.name.endswith("-2.jsonl.gz"))
            self.assertEqual(first.read_bytes(), b"earlier export")
            self.assertEqual(pdf.read_bytes(), b"%PDF-1.7")
            with gzip.open(second) as f:
                self.assertEqual(f.read(), b"")

    def test_sleep_reset_and_unknown_gap(self):
        host = c.Host()
        up = {"wlo1": True}
        down = {"wlo1": False}
        self.assertFalse(host.observe(self.db, 100, 100, 100, up, "wlo1"))
        self.assertTrue(host.observe(self.db, 944, 944, 101, down, ""))
        self.assertEqual(c.condition([-1]*4, host.local), "Wi-Fi disconnected")
        self.assertTrue(host.observe(self.db, 949, 949, 106, up, "wlo1"))
        self.assertTrue(host.observe(self.db, 989, 989, 146, up, "wlo1"))
        self.assertFalse(host.observe(self.db, 5000, 990, 147, up, "wlo1"))
        rows = self.db.execute("SELECT ts,kind,summary FROM history ORDER BY id").fetchall()
        self.assertEqual([r[1] for r in rows],["Sleep","Resume","Wi-Fi","Wi-Fi","Gap"])
        self.assertEqual(rows[0][0],101)
        self.assertIn("843s",rows[1][2])
        self.assertIn("reconnected",rows[3][2])
        self.assertIn("cause unknown",rows[-1][2])
        with patch("dashboard.time.time", return_value=1000):
            self.assertEqual(len(list(ui.events(self.db, ("","",1000,True)))),5)
        c.purge(self.db, c.KEEP+5001)
        self.assertEqual(self.db.execute("SELECT count(*) FROM history").fetchone()[0],5)

    def test_start_and_reboot(self):
        c.startup(self.db, 100, "boot-a")
        self.db.execute("UPDATE heartbeat SET last_packet=99")
        self.assertEqual(c.startup(self.db, 120, "boot-a"),99)
        c.startup(self.db, 800, "boot-b")
        msgs = [r[0] for r in self.db.execute("SELECT summary FROM history ORDER BY id")]
        self.assertEqual(msgs[0],"Collector started")
        self.assertIn("Collector restarted · 20s",msgs[1])
        self.assertIn("computer reboot",msgs[2])

    def test_local_evidence(self):
        root = self.path.parent
        wifi = root/"wlo1"
        (wifi/"wireless").mkdir(parents=True)
        (wifi/"carrier").write_text("0\n")
        routes = root/"route"
        routes.write_text("Header\neth0 00000000 00000000 0003 0 0 100 00000000\n")
        links, route = c.network_state(routes,root)
        self.assertEqual((links,route),({"wlo1":False},"eth0"))
        host = c.Host()
        host.observe(self.db,100,100,100,links,route)
        self.assertIsNone(host.local)
        routes.write_text("Header\n")
        host.observe(self.db,101,101,101,*c.network_state(routes,root))
        self.assertEqual(host.local,"Local IPv4 route unavailable")
        self.assertEqual(c.network_state(root/"missing",root)[1],None)

    def test_classification(self):
        for values, expected in [
            ([None]*4, "Router unreachable"),
            ([1,None,None,None], "Possible ISP connectivity loss"),
            ([1,2,None,None], "External targets unreachable"),
            ([1,None,2,3], "Online"),
            ([None,None,2,3], "Router ping missed"),
            ([None,2,None,None], "Mixed ping failures"),
            ([1,-1,None,None], "Probe error"),
        ]:
            self.assertEqual(c.condition(values),expected)
        mon = c.Monitor()
        for i in range(6):
            mon.record(self.db,100+i*5,[1,None,None,None] if i<3 else [1,2,3,4])
        rows = self.db.execute("SELECT kind,summary FROM history ORDER BY id").fetchall()
        self.assertEqual([r[0] for r in rows],["Incident","Recovery"])
        self.assertTrue(all("Possible ISP" in r[1] for r in rows))

    def test_resume_cannot_complete_stale_outage(self):
        mon = c.Monitor()
        for ts in (100,105):
            mon.record(self.db,ts,[1,None,None,None])
        mon.reset_checks()
        mon.record(self.db,110,[1,None,None,None])
        self.assertFalse(self.db.execute("SELECT * FROM history").fetchall())
        for ts in (115,120,125):
            mon.record(self.db,ts,[-1]*4,"Wi-Fi disconnected")
        mon.reset_checks()
        for ts in (130,135,140):
            mon.record(self.db,ts,[1,2,3,4])
        msgs = [r[0] for r in self.db.execute("SELECT summary FROM history ORDER BY id")]
        self.assertEqual(len(msgs),2)
        self.assertIn("Wi-Fi disconnected",msgs[0])
        self.assertIn("recovered from Wi-Fi disconnected",msgs[1])
