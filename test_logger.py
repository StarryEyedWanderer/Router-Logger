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
            for addr, data in [("127.0.0.2", b"ignore"),
                               ("127.0.0.1", b"<13>Jan  1 10:11:12 ap wifi: 02:00:00:00:00:01 hello")]:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.bind((addr, 0))
                    sender.sendto(data, sock.getsockname())
            deadline = time.monotonic()+1.5
            c.collect(self.db, sock, "127.0.0.1", [], lambda: time.monotonic()>deadline)
        self.assertEqual(self.db.execute("SELECT level,source,device FROM events").fetchall(),
                         [("Notice","wifi","02:00:00:00:00:01")])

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
            self.db.executemany("INSERT INTO events VALUES (?,?,?,?,?)",
                                [c.parse(b"<12>test: Hi", time.time()) for _ in range(3)])
        filters = ("hi","Warning",3600,False)
        rows = ui.events(self.db, filters).fetchall()
        self.assertEqual(len(rows),3)
        self.assertEqual(len(list(ui.events(self.db, filters, (rows[0][1],rows[0][0])))),2)
        with patch.object(ui,"DB",self.path):
            path = self.path.with_suffix(".gz")
            ui.export(path,filters)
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
