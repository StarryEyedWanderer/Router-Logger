import analysis_report as analysis
import diagnostics
from contextlib import closing
import cairo
import io
import datetime
import gzip
import json
import sqlite3
import os
import shutil
import tempfile
from pathlib import Path
import threading
import time
import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, GdkPixbuf, Gio
from collector import DB, KEEP, LABELS, LEVELS, MAC, log_entry


def clock(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%b %d  %H:%M:%S") if ts else "—"


def reader():
    return sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True, timeout=3)


MINUTE = "%Y-%m-%d %H:%M"


def local_minute(value):
    value = value.strip()
    try:
        local = datetime.datetime.strptime(value, MINUTE)
        choices = {local.replace(fold=f).timestamp() for f in (0, 1)}
        valid = sorted(ts for ts in choices if datetime.datetime.fromtimestamp(ts) == local)
    except (ValueError, OverflowError, OSError):
        raise ValueError("Enter a valid local date and time as YYYY-MM-DD HH:MM.") from None
    if not valid:
        raise ValueError("That minute does not exist in your local time zone.")
    return valid


def minute_range(start, end):
    first, last = local_minute(start), local_minute(end)
    if last[-1] < first[0] or datetime.datetime.fromtimestamp(last[-1]) < datetime.datetime.fromtimestamp(first[0]):
        raise ValueError("The ending minute must be at or after the starting minute.")
    return first[0], last[-1] + 60


def events(db, filters, before=None, bounds=None):
    text, level, period, monitor = filters
    sql = ("SELECT e.rowid,e.ts,e.level,e.source,e.device,e.message,e.sender,i.name "
           "FROM events e LEFT JOIN identities i ON e.device=i.mac WHERE e.ts >= ?")
    params = [bounds[0] if bounds else time.time() - period]
    if bounds:
        sql += " AND e.ts < ?"
        params.append(bounds[1])
    if text:
        sql += (" AND (instr(lower(message),lower(?)) OR instr(sender,?) "
                "OR instr(lower(i.name),lower(?)))")
        params.extend([text]*3)
    if level:
        sql += " AND level=?"
        params.append(level)
    if monitor:
        sql += " AND source='monitor' AND sender=''"
    if before:
        sql += " AND (e.ts,e.rowid)<(?,?)"
        params.extend(before)
    return db.execute(sql + " ORDER BY e.ts DESC,e.rowid DESC", params)


def export(folder, filters, bounds):
    """Publish a completed archive under a fresh, app-generated name."""
    folder = Path(folder)
    stamps = [datetime.datetime.fromtimestamp(x).strftime("%Y%m%d-%H%M")
              for x in (bounds[0], bounds[1]-60)]
    stem = f"router-logger-{stamps[0]}_to_{stamps[1]}"
    counts = [0, 0]
    # A single SQLite snapshot keeps event and probe reads consistent.
    with closing(reader()) as db:
        db.execute("BEGIN")
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as tmp:
            scratch = Path(tmp.name)
        try:
            with gzip.open(scratch, "wt", encoding="utf8") as out:
                scoring = analysis.Assessment(db)
                for _, ts, level, source, device, msg, sender, name in events(db, filters, bounds=bounds):
                    out.write(json.dumps(dict(timestamp=ts, level=level, source=source,
                                              device=device, message=msg, sender=sender,
                                              identity=name, assessed=scoring.score(ts,source,device,msg,level,sender))) + "\n")
                    counts[0] += 1
                for ts, target, ms in db.execute(
                        "SELECT * FROM probes WHERE ts>=? AND ts<? ORDER BY ts,target", bounds):
                    out.write(json.dumps(dict(timestamp=ts, target=target, ms=ms)) + "\n")
                    counts[1] += 1
                for ts, name, data in db.execute(
                        "SELECT * FROM metrics WHERE ts>=? AND ts<? ORDER BY ts,name",bounds):
                    out.write(json.dumps(dict(timestamp=ts, diagnostic=name, values=json.loads(data))) + "\n")
                    counts[1] += 1
            # Claim the name exclusively, including when two exports race.
            number = 1
            while True:
                suffix = "" if number == 1 else f"-{number}"
                path = folder / f"{stem}{suffix}.jsonl.gz"
                try:
                    os.link(scratch, path)
                except FileExistsError:
                    number += 1
                    continue
                except OSError:
                    # Some removable drives do not support hard links.
                    try:
                        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    except FileExistsError:
                        number += 1
                        continue
                    try:
                        with os.fdopen(fd, "wb") as dest, scratch.open("rb") as src:
                            shutil.copyfileobj(src, dest)
                    except OSError:
                        path.unlink(missing_ok=True)
                        raise
                break
        finally:
            scratch.unlink(missing_ok=True)
    return path, tuple(counts)


def folder_uri(path):
    return Path(path).absolute().parent.as_uri()


def select(items, selected=0):
    combo = Gtk.ComboBoxText()
    for item in items:
        combo.append_text(item)
    combo.set_active(selected)
    return combo


class Dashboard(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Router Logger")
        self.set_default_size(1080, 720)
        self.set_icon_name("io.github.StarryEyedWanderer.RouterLogger")
        self.samples = []
        self.before = None
        self.pages = []
        self.busy = False
        self.version = 0
        self.last_row = None
        header = Gtk.HeaderBar(title="Router Logger", show_close_button=True)
        self.set_titlebar(header)
        save = Gtk.Button(label="Export…")
        save.connect("clicked", self.save)
        header.pack_end(save)
        devices = Gtk.Button(label="Devices")
        devices.connect("clicked", self.devices)
        header.pack_end(devices)
        history = Gtk.Button(label="History")
        history.connect("clicked", self.history)
        header.pack_end(history)
        diagnostics_button = Gtk.Button(label="Diagnostics")
        diagnostics_button.connect("clicked",self.diagnostics)
        header.pack_end(diagnostics_button)
        self.status = Gtk.Label()
        header.pack_start(self.status)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=18)
        self.add(box)
        self.summary = Gtk.Label(xalign=0, selectable=True)
        box.pack_start(self.summary, False, False, 0)
        self.plot = Gtk.Image(height_request=168)
        box.pack_start(self.plot, False, False, 0)
        toolbar = Gtk.Box(spacing=8)
        box.pack_start(toolbar, False, False, 0)
        self.search = Gtk.SearchEntry(placeholder_text="Search message, sender, MAC or name")
        self.level = select(["All levels", *LEVELS, "Unknown"])
        self.period = select(["Past hour", "24 hours", "7 days", "30 days"], 1)
        self.only = Gtk.ToggleButton(label="Connectivity only")
        self.only.set_tooltip_text("Show sleep, resume, Wi-Fi, collector restarts and ping transitions")
        for widget, signal in [(self.search,"search-changed"), (self.level,"changed"),
                               (self.period,"changed"), (self.only,"toggled")]:
            toolbar.pack_start(widget, widget is self.search, True, 0)
            widget.connect(signal, self.reset)
        self.model = Gtk.ListStore(*([str]*7))
        tree = Gtk.TreeView(model=self.model, enable_search=False)
        for index, (title, width) in enumerate(zip(
                ["Local time","Raw","Assessed","Sender","Source","Device","Message"], [132,80,90,120,105,165,250])):
            cell = Gtk.CellRendererText(ellipsize=3, ypad=6)
            column = Gtk.TreeViewColumn(title, cell, text=index)
            column.set_resizable(True)
            column.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
            column.set_fixed_width(width)
            column.set_expand(index == 6)
            tree.append_column(column)
        scroll = Gtk.ScrolledWindow()
        scroll.add(tree)
        box.pack_start(scroll, True, True, 0)
        self.detail = Gtk.Label(xalign=0, selectable=True, wrap=True, max_width_chars=90,
                                label="Select an event to see the full message.")
        tree.get_selection().connect("changed", self.details)
        box.pack_start(self.detail, False, False, 0)
        foot = Gtk.Box(spacing=8)
        self.notice = Gtk.Label(xalign=0)
        self.newer = Gtk.Button(label="Newer")
        self.older = Gtk.Button(label="Older")
        self.pause = Gtk.ToggleButton(label="Pause view")
        self.newer.connect("clicked", self.page, False)
        self.older.connect("clicked", self.page, True)
        self.pause.connect("toggled", self.pause_changed)
        foot.pack_start(self.notice, True, True, 0)
        for button in (self.pause, self.newer, self.older):
            foot.pack_start(button, False, False, 0)
        box.pack_start(foot, False, False, 0)
        self.show_all()
        self.refresh()
        self.timer = GLib.timeout_add_seconds(5, self.refresh)
        self.connect("destroy", lambda *_: GLib.source_remove(self.timer))

    def filters(self):
        return (self.search.get_text().strip(), self.level.get_active_text()
                if self.level.get_active() else "",
                (3600,86400,604800,KEEP)[self.period.get_active()], self.only.get_active())

    def details(self, selection):
        model, row = selection.get_selected()
        if row is not None:
            self.detail.set_text(model[row][6][:2000])

    def pause_changed(self, *_):
        if not self.pause.get_active():
            self.reset()

    def reset(self, *_):
        self.pages.clear()
        self.before = None
        self.version += 1
        self.refresh(True)

    def page(self, button, older):
        if older and self.last_row:
            self.pages.append(self.before)
            self.before = self.last_row
        elif not older and self.pages:
            self.before = self.pages.pop()
        self.version += 1
        self.refresh(True)

    def refresh(self, force=False):
        if self.busy or (not force and (self.before or self.pause.get_active())):
            return True
        self.busy = True
        self.older.set_sensitive(False)
        self.newer.set_sensitive(False)
        version, filters, before = self.version, self.filters(), self.before

        def query():
            try:
                with closing(reader()) as db:
                    db.set_progress_handler(lambda: int(version != self.version), 5000)
                    beat = db.execute("SELECT ts,last_packet FROM heartbeat").fetchone()
                    samples = db.execute("SELECT * FROM probes WHERE ts>? ORDER BY ts",
                                         (time.time()-900,)).fetchall()
                    scoring = analysis.Assessment(db)
                    rows = [(*r,scoring.score(r[1],r[3],r[4],r[5],r[2],r[6]))
                            for r in events(db, filters, before).fetchmany(201)]
                GLib.idle_add(self.display, version, beat, samples, rows, "")
            except sqlite3.Error as exc:
                GLib.idle_add(self.display, version, None, [], [], str(exc))
        threading.Thread(target=query, daemon=True).start()
        return True

    def display(self, version, beat, samples, rows, error):
        self.busy = False
        if version != self.version:
            self.refresh(True)
            return
        self.status.set_text("●  Collecting" if beat and time.time()-beat[0]<10 else "Collector offline")
        self.summary.set_text("Last syslog   " + clock(beat[1] if beat else None) +
                              "       •       Connectivity over 15 min     Green = reply     Red = missed     Amber = error     Gray = no data")
        self.samples = samples
        self.plot.set_from_pixbuf(self.timeline())
        self.model.clear()
        for _, ts, level, source, device, msg, sender, name, rating in rows[:200]:
            self.model.append([clock(ts),level,rating,sender or "—",source,name or device,msg])
        self.last_row = (rows[199][1], rows[199][0]) if len(rows)>200 else None
        self.older.set_sensitive(bool(self.last_row))
        self.newer.set_sensitive(bool(self.pages))
        self.notice.set_text(error or f"Page {len(self.pages)+1}    ·    {min(200,len(rows))} events    ·    30-day retention")
        return False

    def timeline(self):
        width = 900
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, width, 168)
        ctx = cairo.Context(surface)
        ctx.set_source_rgb(.055,.105,.16)
        ctx.paint()
        ctx.set_font_size(13)
        now = time.time()
        step = (width-255)/180
        for i, name in enumerate(LABELS):
            y = 26+i*38
            ctx.set_source_rgb(.87,.94,1)
            ctx.move_to(16,y+4)
            ctx.show_text(name)
            ctx.set_source_rgb(.19,.25,.32)
            ctx.rectangle(130,y-8,width-255,16)
            ctx.fill()
            value = "—"
            for ts, label, ms in self.samples:
                if label != name or now-ts > 900:
                    continue
                color = (1,.42,.37) if ms is None else ((.98,.74,.32) if ms<0 else (.24,.8,.66))
                ctx.set_source_rgb(*color)
                ctx.rectangle(130+(900-now+ts)*step/5,y-8,max(1,step-.7),16)
                ctx.fill()
                if now-ts < 15:
                    value = "Missed" if ms is None else ("Ping error" if ms<0 else f"{ms:.1f} ms")
            ctx.set_source_rgb(.87,.94,1)
            ctx.move_to(width-105,y+4)
            ctx.show_text(value)

        stream = io.BytesIO()
        surface.write_to_png(stream)
        loader = GdkPixbuf.PixbufLoader.new_with_type("png")
        loader.write(stream.getvalue())
        loader.close()
        return loader.get_pixbuf()

    def edit_identity(self, mac="", name=""):
        dialog = Gtk.Dialog(title="Confirm device", transient_for=self, modal=True)
        dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Confirm", Gtk.ResponseType.OK)
        box = dialog.get_content_area()
        box.set_border_width(16)
        box.set_spacing(8)
        box.add(Gtk.Label(label="Give each interface of the same device the same name."))
        address = Gtk.Entry(text=mac, placeholder_text="MAC address (AA:BB:CC:DD:EE:FF)")
        address.set_editable(not mac)
        label = Gtk.Entry(text=name, placeholder_text="Device name", max_length=80)
        box.add(address)
        box.add(label)
        error = Gtk.Label()
        box.add(error)
        dialog.show_all()
        while dialog.run() == Gtk.ResponseType.OK:
            key = address.get_text().strip().replace("-", ":").upper()
            value = label.get_text().strip()
            if not MAC.fullmatch(key) or not value:
                error.set_text("Enter a valid MAC address and name.")
                continue
            try:
                with closing(sqlite3.connect(DB)) as db, db:
                    if mac:
                        db.execute("INSERT OR REPLACE INTO identities VALUES (?,?)", (key,value))
                    else:
                        db.execute("INSERT INTO identities VALUES (?,?)", (key,value))
                break
            except sqlite3.IntegrityError:
                error.set_text("Already confirmed. Select that address to rename it.")
            except sqlite3.Error as exc:
                error.set_text(str(exc))
        dialog.destroy()

    def diagnostics(self, button):
        dialog = Gtk.Dialog(title="Diagnostics", transient_for=self, modal=True)
        dialog.set_default_size(920,620)
        dialog.add_buttons("Path and MTU", 1, "Refresh", 2, "Save ISP report…", 3,
                           "Close", Gtk.ResponseType.CLOSE)
        box = dialog.get_content_area()
        box.set_border_width(14)
        box.set_spacing(10)
        period = select(["Past hour","24 hours","7 days","30 days"], self.period.get_active())
        box.add(period)
        note = Gtk.Label(xalign=0, wrap=True, selectable=True)
        box.add(note)
        view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True,
                            wrap_mode=Gtk.WrapMode.WORD_CHAR, pixels_below_lines=3)
        scroll = Gtk.ScrolledWindow()
        scroll.add(view)
        box.pack_start(scroll,True,True,0)
        dialog.show_all()
        bounds = None

        def display(text, status):
            if dialog.get_visible():
                view.get_buffer().set_text(text)
                note.set_text(status)
                period.set_sensitive(True)
                for action in (1,2,3):
                    dialog.set_response_sensitive(action, True)
            return False

        def load(action=2, folder=None):
            nonlocal bounds
            if action == 2:
                now = int(time.time())+1
                bounds = now-(3600,86400,604800,KEEP)[period.get_active()],now
            period.set_sensitive(False)
            for key in (1,2,3):
                dialog.set_response_sensitive(key, False)
            note.set_text("Checking the path to 1.1.1.1…" if action==1 else "Reading observations…")

            def work():
                try:
                    status = "All observations in this period. Event filters do not apply."
                    if action==1:
                        data = diagnostics.safe(diagnostics.path_test)
                        text = data.get("Path and MTU",data.get("status","Unavailable"))
                        status = "Manual IPv4 tracepath · pmtu is the estimated path MTU. Silent hops may filter probes."
                    else:
                        with closing(reader()) as db:
                            db.execute("BEGIN")
                            text = analysis.report(db,*bounds,private=action!=3)
                        if action==3:
                            with tempfile.NamedTemporaryFile(mode="w",encoding="utf8",dir=folder,
                                    prefix="router-isp-"+time.strftime("%Y%m%d-%H%M")+"-",
                                    suffix=".txt",delete=False) as report:
                                report.write(text+"\n")
                            status = "Saved locally · "+report.name
                    GLib.idle_add(display,text,status)
                except Exception as exc:
                    GLib.idle_add(display,str(exc),"Unable to complete request")
            threading.Thread(target=work,daemon=True).start()

        period.connect("changed",lambda *_:load())
        load()
        while True:
            action = dialog.run()
            if action==3:
                chooser = Gtk.FileChooserDialog(title="Save ISP report in folder", transient_for=dialog,
                                                action=Gtk.FileChooserAction.SELECT_FOLDER)
                chooser.add_buttons("Cancel",Gtk.ResponseType.CANCEL,"Save",Gtk.ResponseType.OK)
                folder = chooser.get_filename() if chooser.run()==Gtk.ResponseType.OK else None
                chooser.destroy()
                if folder:
                    load(3,folder)
            elif action in (1,2):
                load(action)
            else:
                break
        dialog.destroy()


    def history(self, *_):
        dialog = Gtk.Dialog(title="History", transient_for=self, modal=True)
        dialog.add_buttons("Add entry…", 1, "Newer", 2, "Older", 3, "Close", Gtk.ResponseType.CLOSE)
        box = dialog.get_content_area()
        box.set_border_width(12)
        box.set_spacing(8)
        box.add(Gtk.Label(label="History is kept indefinitely. Gaps mean connectivity was unobserved.", xalign=0))
        category = select(["All history", "Sleep and gaps", "Wi-Fi", "Collector",
                           "Incidents and recoveries", "Link", "Configuration","Hourly","Diagnostics"])
        box.add(category)
        model = Gtk.ListStore(str, str, str, str)
        tree = Gtk.TreeView(model=model)
        for i, title in enumerate(["Local time", "Type", "Count", "Summary"]):
            cell = Gtk.CellRendererText(ypad=5)
            if i == 3:
                cell.set_property("wrap-width", 440)
                cell.set_property("wrap-mode", 2)
            tree.append_column(Gtk.TreeViewColumn(title, cell, text=i))
        scroll = Gtk.ScrolledWindow(min_content_width=820, min_content_height=380)
        scroll.add(tree)
        box.pack_start(scroll, True, True, 0)
        dialog.show_all()
        page = 0
        category.connect("changed", lambda *_: dialog.response(4))
        while True:
            try:
                with closing(reader()) as db:
                    kinds = [(), ("Sleep","Resume","Gap"), ("Wi-Fi",), ("Collector",),
                             ("Incident","Recovery"), ("Link",), ("Configuration",),("Hourly",),("Diagnostic",)][category.get_active()]
                    sql = "SELECT ts,kind,occurrences,summary,last FROM history"
                    if kinds:
                        sql += " WHERE kind IN (" + ",".join("?" for _ in kinds) + ")"
                    rows = db.execute(sql + " ORDER BY id DESC LIMIT 101 OFFSET ?",
                                      (*kinds,page*100)).fetchall()
            except sqlite3.Error as exc:
                self.report(str(exc))
                break
            model.clear()
            for ts, kind, count, summary, last in rows[:100]:
                stamp = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
                if count > 1:
                    summary += " · last " + clock(last)
                model.append([stamp, kind, str(count), summary])
            dialog.set_response_sensitive(2, page > 0)
            dialog.set_response_sensitive(3, len(rows)>100)
            action = dialog.run()
            if action == 4:
                page = 0
            elif action in (2,3):
                page += 1 if action == 3 else -1
            elif action == 1:
                edit = Gtk.Dialog(title="Add history entry", transient_for=dialog, modal=True)
                edit.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Save", Gtk.ResponseType.OK)
                content = edit.get_content_area()
                content.set_border_width(12)
                content.set_spacing(8)
                kind = select(["Configuration", "Incident", "Recovery"])
                entry = Gtk.Entry(placeholder_text="What changed? Leave out passwords.", width_chars=48,
                                  max_length=500)
                content.add(kind)
                content.add(entry)
                edit.set_response_sensitive(Gtk.ResponseType.OK, False)
                entry.connect("changed", lambda e: edit.set_response_sensitive(
                    Gtk.ResponseType.OK, bool(e.get_text().strip())))
                edit.show_all()
                if edit.run() == Gtk.ResponseType.OK:
                    try:
                        with closing(sqlite3.connect(DB)) as db, db:
                            log_entry(db, time.time(), kind.get_active_text(), entry.get_text().strip())
                        page = 0
                        category.set_active(0)
                    except sqlite3.Error as exc:
                        self.report(str(exc))
                edit.destroy()
            else:
                break
        dialog.destroy()

    def devices(self, button):
        button.set_sensitive(False)
        button.set_label("Reading…")
        period = self.filters()[2]

        def show(rows, error):
            button.set_label("Devices")
            button.set_sensitive(True)
            if error:
                self.report(error)
                return
            dialog = Gtk.Dialog(title="Devices", transient_for=self, modal=True)
            dialog.add_buttons("Add MAC…", 1, "Confirm or rename…", 2, "Remove identity…", 3,
                               "View events", 4, "Close", Gtk.ResponseType.CLOSE)
            model = Gtk.ListStore(str, str, str, int)
            for device, last, count, name in rows:
                model.append([device, name or "", clock(last), count])
            view = Gtk.TreeView(model=model)
            for i, name in enumerate(["MAC address", "Confirmed name", "Last mention", "Events"]):
                view.append_column(Gtk.TreeViewColumn(name, Gtk.CellRendererText(ypad=4), text=i))
            scroll = Gtk.ScrolledWindow(min_content_width=670, min_content_height=300)
            scroll.add(view)
            box = dialog.get_content_area()
            box.set_border_width(12)
            box.add(Gtk.Label(label="Confirmed names stay until removed. Counts use the selected period.",
                              xalign=0, margin_bottom=10))
            box.pack_start(scroll, True, True, 0)
            selection = view.get_selection()

            def changed(sel):
                _, row = sel.get_selected()
                for action in (2, 3, 4):
                    dialog.set_response_sensitive(action, row is not None and
                                                  (action != 3 or bool(model[row][1])))
            selection.connect("changed", changed)
            changed(selection)
            dialog.show_all()
            action = dialog.run()
            _, row = selection.get_selected()
            if row is not None:
                mac, name = model[row][0], model[row][1]
            dialog.destroy()
            if action == 1:
                self.edit_identity()
            elif row is None:
                return
            elif action == 2:
                self.edit_identity(mac, name)
            elif action == 3:
                ask = Gtk.MessageDialog(transient_for=self, text=f"Remove {name} for {mac}?")
                ask.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Remove", Gtk.ResponseType.OK)
                remove = ask.run() == Gtk.ResponseType.OK
                ask.destroy()
                if remove:
                    try:
                        with closing(sqlite3.connect(DB)) as db, db:
                            db.execute("DELETE FROM identities WHERE mac=?", (mac,))
                    except sqlite3.Error as exc:
                        self.report(str(exc))
            elif action == 4:
                self.only.set_active(False)
                self.level.set_active(0)
                self.search.set_text(mac)
                self.reset()
                return
            else:
                return
            self.reset()
            self.devices(button)

        def worker():
            try:
                with closing(reader()) as db:
                    rows = db.execute("""
                        WITH recent AS (
                            SELECT device,max(ts) AS last,count(*) AS n FROM events
                            WHERE ts>=? AND device!='' GROUP BY device
                        )
                        SELECT device,last,n,name FROM recent LEFT JOIN identities ON device=mac
                        UNION ALL
                        SELECT mac,NULL,0,name FROM identities WHERE mac NOT IN
                            (SELECT device FROM recent) ORDER BY 2 DESC
                    """, (time.time()-period,)).fetchall()
                GLib.idle_add(show, rows, "")
            except sqlite3.Error as exc:
                GLib.idle_add(show, [], str(exc))
        threading.Thread(target=worker, daemon=True).start()

    def save(self, button):
        filters = self.filters()
        dialog = Gtk.Dialog(title="Export logs", transient_for=self, modal=True)
        dialog.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Choose folder…", Gtk.ResponseType.OK)
        box = dialog.get_content_area()
        box.set_border_width(16)
        box.set_spacing(10)
        box.add(Gtk.Label(label="Local time  ·  YYYY-MM-DD HH:MM  ·  Both minutes included", xalign=0))
        fields = []
        now = time.time()
        for label, ts in [("From", now-filters[2]), ("Through", now)]:
            row = Gtk.Box(spacing=12)
            row.add(Gtk.Label(label=label, width_chars=9, xalign=0))
            entry = Gtk.Entry(text=datetime.datetime.fromtimestamp(ts).strftime(MINUTE))
            entry.set_activates_default(True)
            row.pack_start(entry, True, True, 0)
            fields.append(entry)
            box.add(row)
        box.add(Gtk.Label(label="Includes filtered events, all probes and diagnostics (may include public IP and BSSID).\n"
                          "Only stored samples are available (30-day retention).", xalign=0))
        error = Gtk.Label(xalign=0, wrap=True)
        box.add(error)
        dialog.set_default_response(Gtk.ResponseType.OK)
        dialog.show_all()
        while dialog.run() == Gtk.ResponseType.OK:
            try:
                bounds = minute_range(*(entry.get_text() for entry in fields))
                break
            except ValueError as exc:
                error.set_text(str(exc))
        else:
            dialog.destroy()
            return
        dialog.destroy()
        chooser = Gtk.FileChooserDialog(title="Choose export folder", transient_for=self,
                                        action=Gtk.FileChooserAction.SELECT_FOLDER)
        chooser.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Export", Gtk.ResponseType.OK)
        folder = chooser.get_filename() if chooser.run() == Gtk.ResponseType.OK else None
        chooser.destroy()
        if not folder:
            return
        button.set_sensitive(False)
        button.set_label("Exporting…")
        app = self.get_application()
        app.hold()

        def done(path, counts, failure):
            try:
                if not self.get_visible():
                    return
                button.set_label("Export…")
                button.set_sensitive(True)
                if failure:
                    self.report("Export failed — " + failure)
                    return
                message = Gtk.MessageDialog(transient_for=self, text="Export saved")
                message.format_secondary_text(f"{counts[0]:,} events · {counts[1]:,} checks\n{path}")
                message.add_buttons("Open containing folder", Gtk.ResponseType.ACCEPT,
                                    "Close", Gtk.ResponseType.CLOSE)
                response = message.run()
                message.destroy()
                if response == Gtk.ResponseType.ACCEPT:
                    try:
                        Gio.AppInfo.launch_default_for_uri(folder_uri(path), None)
                    except GLib.Error as exc:
                        self.report(f"Could not open the folder — {exc}\n{path}")
            finally:
                app.release()

        def worker():
            try:
                path, counts = export(folder, filters, bounds)
            except Exception as exc:
                GLib.idle_add(done, None, None, str(exc))
            else:
                GLib.idle_add(done, path, counts, "")
        threading.Thread(target=worker, daemon=True).start()

    def report(self, result):
        dialog = Gtk.MessageDialog(transient_for=self, text=result, buttons=Gtk.ButtonsType.OK)
        dialog.run()
        dialog.destroy()


if __name__ == "__main__":
    GLib.set_application_name("Router Logger")
    app = Gtk.Application(application_id="io.github.StarryEyedWanderer.RouterLogger")
    app.connect("activate", lambda a: (a.get_active_window() or Dashboard(a)).present())
    app.run()
