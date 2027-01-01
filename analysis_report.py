"""Analyze stored observations only. No network activity in reports."""
from collections import Counter, defaultdict
from datetime import datetime
import json
import re
import statistics
from itertools import groupby

LABELS = ("Router","ISP gateway","Cloudflare","Google")


def stamp(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def assessed(source, message, level, sender=""):
    msg = message.lower()
    if source=="monitor" and not sender:
        if "possible isp" in msg or "unreachable" in msg:
            return "High" if level=="Warning" else "Info"
    if source=="bsd" and ("sending act frame" in msg or "no response" in msg):
        return "Low"
    if source=="acsd" and "abort" in msg:
        return "Review"
    if source=="kernel" and "link up" in msg:
        return "Info"
    if source=="kernel" and "link down" in msg:
        return "Review"
    if "timeout" in msg or "handshake failed" in msg:
        return "Review"
    return {"Emergency":"High","Critical":"High","Alert":"High","Error":"Review",
            "Warning":"Review","Unknown":"Unknown"}.get(level,"Info")


def category(source, msg):
    msg = msg.lower()
    if "group key" in msg and ("timeout" in msg or "fail" in msg):
        return "group key failure"
    if "4-way handshake timeout" in msg or "authentication fail" in msg or "handshake failed" in msg:
        return "authentication failure"
    if source=="bsd" and "no response" in msg:
        return "steering unanswered"
    if "disassociated" in msg or "deauth_ind" in msg or "disconnected" in msg:
        return "disconnect"
    if "channel" in msg and ("switch" in msg or "chang" in msg):
        return "channel change"
    if re.search(r"segfault|process .* crashed|out of memory: kill", msg):
        return "possible process crash"
    if "link down" in msg:
        return "link down"


def rounds(db, start, end):
    rows = db.execute("SELECT ts,target,latency FROM probes WHERE ts>=? AND ts<? ORDER BY ts,target",
                      (start,end))
    for ts, group in groupby(rows,lambda r:r[0]):
        row = {k:v for _,k,v in group}
        if all(k in row for k in LABELS):
            yield ts, tuple(row[k] for k in LABELS)


def valid(row):
    return -1 not in row and row[0] is not None


def lost(row):
    return row[2:] == (None,None)


def incidents(samples):
    # Require three consecutive external misses with a responding router.
    start = prev = None
    count = gw = 0
    for ts,row in samples:
        if start is not None and (ts-prev>10 or not valid(row) or not lost(row)):
            recovered = ts-prev<=10 and valid(row) and not lost(row)
            if count>=3:
                yield start, ts if recovered else None, count, gw
            start = None
            count = gw = 0
        if valid(row) and lost(row):
            if start is None:
                start = ts
            count += 1
            gw += row[1] is None
        prev = ts
    if start is not None and count>=3:
        yield start,None,count,gw


def stats(values):
    if not values:
        return "unavailable"
    ordered = sorted(values)
    return "median %.1f · p95 %.1f · p99 %.1f ms" % (
        statistics.median(ordered), ordered[(95*len(ordered)-1)//100],
        ordered[(99*len(ordered)-1)//100])


def availability(count):
    n,miss = count
    return f"{100*(1-miss/n):.3f}%  ({miss}/{n} missed)" if n else "unavailable"


def hourly(db, end):
    rows = list(rounds(db,end-3600,end))
    checks = [row for _,row in rows if valid(row)]
    if not checks:
        return None
    retries = sum(lost(row) for row in checks)
    cloud = [r[2] for r in checks if r[2] is not None]
    summary = f"{stamp(end-3600)} · external {availability((len(checks),retries))} · Cloudflare {stats(cloud)}"
    topics = defaultdict(list)
    for topic,ts in db.execute("""
            SELECT coalesce(topic,summary),ts FROM history
            WHERE kind='Incident' AND ts>=? AND ts<? ORDER BY ts""",(end-86400,end)):
        topics[topic.split(" · three consecutive")[0]].append(ts)
    for topic,times in topics.items():
        if times[-1] >= end-3600 and periodic(times):
            summary += f" · {topic}"+periodic(times)
    return summary
def report(db, start, end, private=False):
    """Plain-text ISP report by default. Local details are an explicit separate view."""
    lines = ["Router Logger   /   "+stamp(start)+" – "+stamp(end)+" (local, end exclusive)",
             "ICMP every ~5 s • Cloudflare 1.1.1.1 and Google 8.8.8.8",
             "External availability counts either reply with the router reachable.",
             "Missing rounds, probe errors and router misses are excluded from this rate."]
    periods = defaultdict(lambda:[0,0])
    totals = [0,0]
    rolling = [0,0]
    count = errors = local = gaps = 0
    prev = None
    prev_row = ()
    latency = [[] for _ in LABELS]
    jitter = [0.0]*4
    pairs = [0]*4
    misses = [0]*4
    tested = [0]*4
    minute = defaultdict(list)
    for ts,row in rounds(db,start,end):
        count += 1
        near = prev is not None and ts-prev<=10
        if prev is not None and not near:
            gaps += 1
        for i,v in enumerate(row):
            if v == -1:
                continue
            tested[i] += 1
            if v is None:
                misses[i] += 1
                continue
            latency[i].append(v)
            if near and prev_row[i] not in (None,-1):
                jitter[i] += abs(v-prev_row[i])
                pairs[i] += 1
        prev,prev_row = ts,row
        if -1 in row:
            errors += 1
        elif row[0] is None:
            local += 1
        else:
            if ts >= end-300:
                rolling[0] += 1
                rolling[1] += lost(row)
            dt = datetime.fromtimestamp(ts)
            for bucket in (totals, periods[dt.date().isoformat()], periods[dt.strftime("%G-W%V")],
                           periods[dt.strftime("%Y-%m")]):
                bucket[0] += 1
                bucket[1] += lost(row)
            if row[2] is not None:
                minute[ts//60].append(row[2])
    lines.extend(["", "EXTERNAL AVAILABILITY   "+availability(totals),
                  "Last 5 minutes of range   "+availability(rolling),
                  f"{count} recorded rounds · {errors} probe errors · {local} router misses · {gaps} gaps >10 s",
                  "Sample percentages cover observed checks only. Calendar periods may be partial."])
    for i,k in enumerate(LABELS):
        j = f"{jitter[i]/pairs[i]:.1f} ms" if pairs[i] else "—"
        lines.append(f"{k}   {stats(latency[i])} · jitter {j} · loss {misses[i]}/{tested[i]}")
    runs = list(incidents(rounds(db,start,end)))
    lines.extend(["",f"EXTERNAL INTERRUPTIONS   {len(runs)} runs of ≥3 misses · router responding"])
    durations = []
    intervals = []
    for idx,(ts,finish,n,gw) in enumerate(runs):
        duration = "recovery unknown" if finish is None else f"~{finish-ts}s to first reply"
        lines.append(f"{stamp(ts)}   {duration} · {n} missed rounds · gateway missed {gw}/{n}")
        evidence = []
        for name,total,ok in db.execute("""
                SELECT name,count(*),sum(coalesce(json_extract(data,'$.status'),'OK')='OK')
                FROM metrics WHERE ts>=? AND ts<? AND name IN ('DNS','TCP','HTTPS','Modem','IPv6')
                GROUP BY name ORDER BY name""",(ts,finish if finish is not None else ts+1)):
            evidence.append(f"{name} {ok}/{total}")
        if evidence:
            lines.append("    Scheduled checks OK (unavailable counts as non-OK) · "+" · ".join(evidence))
        if finish is not None:
            durations.append(finish-ts)
        if idx and runs[idx-1][1] is not None:
            intervals.append(ts-runs[idx-1][0])
    if durations:
        lines.append(f"Mean recovery time {statistics.mean(durations):.1f} s")
    if intervals:
        lines.append(f"Mean time between observed starts {statistics.mean(intervals)/3600:.2f} h (includes gaps)")
    pattern = periodic([r[0] for r in runs])
    if pattern:
        lines.append("Start pattern"+pattern)
    for fmt in ("%A","%H:00","%A %H:00"):
        for key,n in Counter(datetime.fromtimestamp(r[0]).strftime(fmt) for r in runs).most_common(5):
            if n>=2:
                lines.append(f"Repeated starts · {key} × {n}")
    lines.extend(["","CALENDAR   day / ISO week / month"])
    lines.extend(k+"   "+availability(periods[k]) for k in sorted(periods,key=lambda k:(-len(k),k)))
    if not private:
        return "\n".join(lines)
    return "\n".join(lines+details(db,start,end,minute))


def details(db,start,end,minute):
    lines = ["","PERFORMANCE   Cloudflare minute medians"]
    med = {k:statistics.median(v) for k,v in minute.items()}
    busy = defaultdict(list)
    wan = defaultdict(list)
    ranges = defaultdict(list)
    active = defaultdict(set)
    events = defaultdict(list)
    timings = defaultdict(list)
    failures = Counter()
    counts = Counter()
    latest = {}
    for ts,name,payload in db.execute("SELECT * FROM metrics WHERE ts>=? AND ts<? ORDER BY ts",(start,end)):
        d = json.loads(payload)
        latest[name] = ts,d
        counts[name]+=1
        if d.get("status","OK")!="OK":
            failures[name]+=1
        if name=="Local" and "rx Mbps" in d:
            busy[ts//60].append(d["rx Mbps"]+d.get("tx Mbps",0))
        if name=="Router SSH" and "wan0_ifname" in d:
            stem = d["wan0_ifname"]+" "
            if stem+"rx Mbps" in d:
                wan[ts//60].append(d[stem+"rx Mbps"]+d.get(stem+"tx Mbps",0))
        for key,value in d.items():
            if isinstance(value,(int,float)) and key.endswith((" Mbps"," %"," dBm"," dB"," °C"," delta")):
                ranges[name+" "+key].append(value)
            if key.endswith(" ms"):
                timings[name+" "+key].append(value)
    for ts,source,device,msg in db.execute("SELECT ts,source,device,message FROM events WHERE ts>=? AND ts<? ORDER BY ts",(start,end)):
        if device:
            active[device].add(int(ts//60))
        kind = category(source,msg)
        if kind:
            times = events[device or source,kind]
            if not times or ts-times[-1]>10:
                times.append(ts)
    source = "local"
    if len(wan.keys() & med.keys()) >= 10:
        busy = wan
        source = "WAN"
    rates = {k:statistics.mean(v) for k,v in busy.items() if k in med}
    if len(rates)>=10:
        order = sorted(rates,key=rates.get)
        size = len(order)//5
        lo,hi = order[:size],order[-size:]
        if rates[hi[0]]>rates[lo[-1]]:
            diff = statistics.median(med[k] for k in hi)-statistics.median(med[k] for k in lo)
            lines.append(f"Loaded minus quiet latency {diff:+.1f} ms (top/bottom fifth of {source} traffic, possible queueing)")
    if len(med)>=10:
        baseline = statistics.median(med.values())
        spikes = [k for k,v in med.items() if v>max(2*baseline,baseline+30)]
        lines.append(f"Baseline {baseline:.1f} ms · {len(spikes)} elevated minutes · {len(med)} measured")
        lines.append("Device log activity during elevated minutes (coincidence does not establish cause)")
        spikes = set(spikes)
        for n,dev in sorted(((len(spikes&times),dev) for dev,times in active.items()),reverse=True)[:8]:
            if n:
                lines.append(f"{dev}   {n}/{len(spikes)} elevated · {len(active[dev]&med.keys())}/{len(med)} overall")
    lines.extend(["","WI-FI AND SYSTEM EVENTS   duplicates within 10 s grouped"])
    labels = dict(db.execute("SELECT mac,name FROM identities"))
    for (dev,kind),times in sorted(events.items(),key=lambda item:-len(item[1])):
        lines.append(f"{labels.get(dev,dev)}   {kind} × {len(times)}"+periodic(times))
    lines.extend([
                  "", "DIAGNOSTICS   latest sample in range · non-OK includes unavailable checks"])
    for key,values in sorted(timings.items()):
        lines.append(key+"   "+stats(values))
    for key,values in sorted(ranges.items()):
        if key.endswith(" delta"):
            lines.append(f"{key}   total {sum(values):g}")
        else:
            lines.append(f"{key}   min {min(values):g} · median {statistics.median(values):g} · max {max(values):g}")
    for name,(ts,d) in sorted(latest.items()):
        lines.append(f"\n{name}   {stamp(ts)} · {failures[name]}/{counts[name]} non-OK")
        lines.extend(f"    {k}   {v}" for k,v in sorted(d.items()))
    if not latest:
        lines.append("No diagnostic samples in this range.")
    return lines


def periodic(times):
    if len(times)<3:
        return ""
    intervals = Counter(round((b-a)/60) for a,b in zip(times,times[1:]) if b-a>=60)
    minute,n = Counter(datetime.fromtimestamp(ts).minute for ts in times).most_common(1)[0]
    result = ""
    if intervals:
        delta,hits = intervals.most_common(1)[0]
        if hits>=2:
            result += f" · ~{delta} min interval × {hits}"
    if n>=3 and len({int(ts//3600) for ts in times if datetime.fromtimestamp(ts).minute==minute})>=3:
        result += f" · {n} at :{minute:02d}"
    return result


class Assessment:
    """Bounded minute cache shared by event pages and streaming exports."""
    def __init__(self, db):
        self.db = db
        self.minute = None

    def score(self, ts, source, device, message, level, sender):
        base = assessed(source,message,level,sender)
        kind = category(source,message)
        if not kind:
            return base
        minute = int(ts//60)*60
        if minute != self.minute:
            self.minute = minute
            self.repeats = Counter()
            for src,dev,msg in self.db.execute(
                    "SELECT source,device,message FROM events WHERE ts>=? AND ts<?",(minute,minute+60)):
                k = category(src,msg)
                if k:
                    self.repeats[dev or src,k] += 1
            self.loss = list(incidents(rounds(self.db,minute-15,minute+75)))
        if any(a-5<=ts<=(b or a+5*n)+5 for a,b,n,_ in self.loss):
            return "High"
        if self.repeats[device or source,kind]>=5:
            return "Review" if base in ("Low","Info") else "High"
        return base

