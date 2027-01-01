import concurrent.futures
import gzip
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock

import analysis_report as a
import collector as c
import dashboard
import diagnostics as d


class Diagnostics(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/"test.sqlite"
        self.db = c.database(self.path)
        self.addCleanup(self.db.close)

    def test_sleep_and_wan(self):
        mon = c.Monitor()
        for ts in [10,15,20,863,868]+list(range(873,970,5)):
            values = [2,10,20,22]
            if ts in (863,868):
                values = [-1]*4
            if 873<=ts<953:
                values = [3,None,None,None]
            mon.record(self.db,ts,values)
        report = a.report(self.db,0,1000)
        self.assertIn("~80s to first reply",report)
        self.assertIn("gateway missed 16/16",report)
        self.assertIn("16/23 missed",report)
        self.assertIn("1 gaps",report)
        self.assertIn("80s to sustained recovery",self.db.execute(
            "SELECT summary FROM history WHERE kind='Recovery'").fetchone()[0])
        self.assertIn("16/23 missed",a.hourly(self.db,3600))

    def test_gap_never_counts_as_recovery(self):
        miss = (1,None,None,None)
        rows = [(i,miss) for i in (5,10,15,20,800,805)]
        self.assertEqual(list(a.incidents(rows)),[(5,None,4,4)])
        self.assertEqual(list(a.incidents([(i,(None,)*4) for i in range(5)])),[])

    def test_no_valid_rounds(self):
        c.Monitor().record(self.db,100,[-1]*4)
        self.assertIn("AVAILABILITY   unavailable",a.report(self.db,0,200))
        self.assertIsNone(a.hourly(self.db,3600))

    def test_radio(self):
        result = d.wifi("Connected to 00:01:02:03:04:05\nfreq: 5180\nsignal: -52 dBm",
                        "tx retries: 12\ntx bitrate: 200.3 MBit/s\nrx bitrate: 71 MBit/s",
                        "Survey data\nnoise: -66\nSurvey data\nfrequency: 5180 [in use]\nnoise: -92 dBm")
        self.assertEqual(result["SNR dB"],40)
        self.assertEqual(result["TX retries"],12)
        self.assertEqual(result["frequency MHz"],5180)
        self.assertNotIn("SNR dB",d.wifi("signal: -54 dBm","",""))

    def test_router(self):
        text = """wan0_ifname=eth2
uptime=3500
wan0_uptime=2100
wan0_expires=4000
cpu  50 0 50 100 0 0 0 0
MemTotal: 1000 kB
MemAvailable: 280 kB
nf_conntrack_count=10
nf_conntrack_max=100
thermal_zone0=60500
password=never
eth2: 2500000 1 2 3 0 0 0 0 12000 1 0 0 0 0 0 0"""
        data = d.parse_router(text)
        self.assertEqual(data["WAN age estimate s"],1400)
        self.assertEqual(data["lease remaining estimate s"],500)
        self.assertEqual(data["NAT table %"],10)
        self.assertEqual(data["RAM used %"],72)
        self.assertNotIn("password",data)
        with patch.dict(os.environ, RL_DOWNLOAD_MBPS="2"):
            d.derive(data,{"cpu_total":100,"cpu_idle":75,"eth2 rx_bytes":0},10)
        self.assertEqual(data["CPU %"],75)
        self.assertEqual(data["rx utilization %"],100)
        self.assertEqual(data["eth2 rx_dropped"],3)
        with patch("diagnostics.run",return_value=Mock(returncode=0,stdout=text)) as run:
            d.router_stats("192.0.2.1","observer","2222")
            self.assertIn("-oStrictHostKeyChecking=yes",run.call_args.args)
            self.assertIn("-oBatchMode=yes",run.call_args.args)
            self.assertNotIn("nvram show",run.call_args.kwargs["stdin"])

    def test_rate_reset(self):
        for elapsed in (0,65,5):
            data = {"tx_bytes":0}
            d.derive(data,{"tx_bytes":100},elapsed)
            self.assertNotIn("tx Mbps",data)

    def test_missing_tool_and_timeout(self):
        with patch("diagnostics.run",side_effect=FileNotFoundError(2,"missing","iw")):
            self.assertEqual(d.safe(lambda:d.radio("wlan0")),{"status":"Missing iw"})
        with patch("diagnostics.run",side_effect=subprocess.TimeoutExpired("curl",1)):
            self.assertEqual(d.safe(d.web),{"status":"Timeout"})
        with patch("collector.subprocess.run",side_effect=subprocess.TimeoutExpired("ping",4)):
            self.assertEqual(c.probe("192.0.2.10"),-1)

    def test_https(self):
        with patch("diagnostics.run",return_value=Mock(returncode=0,stdout="204 0.01 0.03 0.06 0.08")):
            self.assertEqual(d.web(),{"HTTP":204,"status":"OK","DNS ms":10,"TCP ms":20,
                                      "TLS ms":30,"first byte ms":80})

    def test_scheduler(self):
        with concurrent.futures.ThreadPoolExecutor(2) as pool, patch("diagnostics.host_stats",return_value={}), \
                patch.dict(os.environ,RL_SSH_USER=""):
            s = d.Scheduler(pool,"192.0.2.1")
            self.assertNotIn("Router SSH",s.jobs)
            s.jobs = {"TCP":(30,lambda:{"connect ms":10})}
            s.tick(self.db,10,100,{},None,False)
            concurrent.futures.wait([j for _,j in s.pending.values()])
            s.tick(self.db,11,101,{},None,False)
            self.assertEqual(len(s.pending),0)
            s.tick(self.db,40,130,{},None,False)
            s.tick(self.db,900,990,{},None,True)
            self.assertEqual(self.db.execute("SELECT count(*) FROM metrics").fetchone()[0],2)

    def test_retention_and_privacy(self):
        s = d.Scheduler(None,"192.0.2.1")
        s.store(self.db,10,"Public IP",{"IPv4":"192.0.2.2"})
        s.store(self.db,910,"Public IP",{"IPv4":"192.0.2.3"})
        self.db.commit()
        self.assertNotIn("192.0.2.",a.report(self.db,0,1000))
        self.assertIn("192.0.2.3",a.report(self.db,0,1000,True))
        with patch.object(dashboard,"DB",self.path):
            file,counts = dashboard.export(self.path.parent,("","",3600,False),(0,910))
            self.assertEqual(counts,(0,1))
            with gzip.open(file) as stream:
                self.assertEqual(json.loads(stream.read())["diagnostic"],"Public IP")
        c.purge(self.db,1000+c.KEEP)
        self.assertFalse(self.db.execute("SELECT * FROM metrics").fetchall())
        self.assertEqual(self.db.execute("SELECT summary FROM history").fetchone()[0],
                         "Public IP · IPv4 changed")

    def test_repeated_group_key(self):
        data = b"<8>hostapd: 02:00:00:00:00:01 WPA: group key handshake failed"
        c.record_batch(self.db,[(*c.parse(data,i),"router") for i in (100,101,3700,7300)])
        self.assertIn("~60 min interval",a.report(self.db,0,8000,True))
        self.assertEqual(self.db.execute("SELECT count(*) FROM history").fetchone()[0],3)
        self.assertEqual(a.assessed("bsd","STA: no response","Emergency"),"Low")
        self.assertEqual(a.assessed("kernel","eth6 Link Up","Critical"),"Info")


    def test_isp_evidence(self):
        mon = c.Monitor()
        for ts in (60,65,70,75):
            mon.record(self.db,ts,[1,None,None,None] if ts<75 else [1,2,3,4])
        scheduler = d.Scheduler(None,"192.0.2.1")
        scheduler.store(self.db,65,"HTTPS",{"status":"Timeout"})
        scheduler.store(self.db,75,"HTTPS",{"status":"OK"})
        scheduler.store(self.db,65,"Public IP",{"IPv4":"192.0.2.55"})
        text = a.report(self.db,0,100)
        self.assertIn("HTTPS 0/1",text)
        self.assertNotIn("192.0.2",text)

    def test_mtu_fallback(self):
        with patch("diagnostics.run",side_effect=[FileNotFoundError(),Mock(returncode=1),Mock(returncode=0)]):
            self.assertIn("1492 bytes replied",d.path_test()["Path and MTU"])

    def test_assessment_preserves_raw(self):
        mon = c.Monitor()
        for ts in (100,105,110):
            mon.record(self.db,ts,[1,None,None,None])
        score = a.Assessment(self.db)
        self.assertEqual(score.score(105,"bsd","client","no response","Emergency","router"),"High")
        self.assertEqual(score.score(210,"bsd","client","no response","Emergency","router"),"Low")

    def test_hourly_recurrence(self):
        for ts in (300,3900,7500):
            c.log_entry(self.db,ts,"Incident","Wi-Fi","client group key")
        c.Monitor().record(self.db,7500,[1,2,3,4])
        self.assertIn("~60 min",a.hourly(self.db,10800))
