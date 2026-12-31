from contextlib import closing
import cairo
import io
import datetime
import gzip
import json
import sqlite3
import threading
import time
import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib, GdkPixbuf
from collector import DB, KEEP, LABELS, LEVELS


def clock(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%b %d  %H:%M:%S") if ts else "—"


def reader():
    return sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True, timeout=3)


def events(db, filters, before=None):
    text, level, period, monitor = filters
    sql = "SELECT rowid,ts,level,source,device,message FROM events WHERE ts >= ?"
    params = [time.time() - period]
    if text:
        sql += " AND instr(lower(message),lower(?))"
        params.append(text)
    if level:
        sql += " AND level=?"
        params.append(level)
    if monitor:
        sql += " AND source='monitor'"
    if before:
        sql += " AND (ts,rowid)<(?,?)"
        params.extend(before)
    return db.execute(sql + " ORDER BY ts DESC,rowid DESC", params)


def export(path, filters):
    with closing(reader()) as db, gzip.open(path, "wt", encoding="utf8") as out:
        for _, ts, level, source, device, msg in events(db, filters):
            out.write(json.dumps(dict(timestamp=ts, level=level, source=source,
                                      device=device, message=msg)) + "\n")
        for ts, target, ms in db.execute("SELECT * FROM probes WHERE ts>=?",
                                         (time.time()-filters[2],)):
            out.write(json.dumps(dict(timestamp=ts, target=target, ms=ms)) + "\n")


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
        self.search = Gtk.SearchEntry(placeholder_text="Search logs or a device MAC")
        self.level = select(["All levels", *LEVELS, "Unknown"])
        self.period = select(["Past hour", "24 hours", "7 days", "30 days"], 1)
        self.only = Gtk.ToggleButton(label="Connectivity only")
        for widget, signal in [(self.search,"search-changed"), (self.level,"changed"),
                               (self.period,"changed"), (self.only,"toggled")]:
            toolbar.pack_start(widget, widget is self.search, True, 0)
            widget.connect(signal, self.reset)
        self.model = Gtk.ListStore(*([str]*5))
        tree = Gtk.TreeView(model=self.model, enable_search=False)
        for index, (title, width) in enumerate(zip(
                ["Local time","Level","Source","Device","Message"], [150,88,115,165,300])):
            cell = Gtk.CellRendererText(ellipsize=3, ypad=6)
            column = Gtk.TreeViewColumn(title, cell, text=index)
            column.set_resizable(True)
            column.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
            column.set_fixed_width(width)
            column.set_expand(index == 4)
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
            self.detail.set_text(model[row][4][:2000])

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
                    rows = events(db, filters, before).fetchmany(201)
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
                              "       •       Connectivity over 15 min     Green = reply     Red = missed     Gray = no data")
        self.samples = samples
        self.plot.set_from_pixbuf(self.timeline())
        self.model.clear()
        for _, ts, level, source, device, msg in rows[:200]:
            self.model.append([clock(ts),level,source,device,msg])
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

    def devices(self, button):
        button.set_sensitive(False)
        button.set_label("Reading…")
        period = self.filters()[2]

        def show(rows, error):
            button.set_label("Devices")
            button.set_sensitive(True)
            if not rows:
                self.report(error or "No MAC addresses logged during this period.")
                return
            dialog = Gtk.Dialog(title="Devices mentioned in logs", transient_for=self)
            dialog.add_buttons("Close", Gtk.ResponseType.CANCEL, "View events", Gtk.ResponseType.OK)
            model = Gtk.ListStore(str, str, int)
            for device, last, count in rows:
                model.append([device, clock(last), count])
            view = Gtk.TreeView(model=model)
            for i, name in enumerate(["MAC address", "Last mention", "Events"]):
                view.append_column(Gtk.TreeViewColumn(name, Gtk.CellRendererText(), text=i))
            scroll = Gtk.ScrolledWindow(min_content_width=480, min_content_height=300)
            scroll.add(view)
            dialog.get_content_area().add(scroll)
            dialog.show_all()
            if dialog.run() == Gtk.ResponseType.OK:
                _, row = view.get_selection().get_selected()
                if row is not None:
                    self.only.set_active(False)
                    self.level.set_active(0)
                    self.search.set_text(model[row][0])
                    self.reset()
            dialog.destroy()

        def worker():
            try:
                with closing(reader()) as db:
                    rows = db.execute("SELECT device,max(ts),count(*) FROM events "
                                      "WHERE ts>=? AND device!='' GROUP BY device ORDER BY 2 DESC",
                                      (time.time()-period,)).fetchall()
                GLib.idle_add(show, rows, "")
            except sqlite3.Error as exc:
                GLib.idle_add(show, [], str(exc))
        threading.Thread(target=worker, daemon=True).start()

    def save(self, *_):
        dialog = Gtk.FileChooserDialog(title="Export filtered events and all probes in time range",
                                       transient_for=self, action=Gtk.FileChooserAction.SAVE)
        dialog.add_buttons("Cancel",Gtk.ResponseType.CANCEL,"Export",Gtk.ResponseType.OK)
        dialog.set_current_name("router-logger.jsonl.gz")
        dialog.set_do_overwrite_confirmation(True)
        if dialog.run() == Gtk.ResponseType.OK:
            path, filters = dialog.get_filename(), self.filters()
            def worker():
                try:
                    export(path, filters)
                    result = "Export saved to " + path
                except (OSError, sqlite3.Error) as exc:
                    result = str(exc)
                GLib.idle_add(self.report, result)
            threading.Thread(target=worker, daemon=True).start()
        dialog.destroy()

    def report(self, result):
        dialog = Gtk.MessageDialog(transient_for=self, text=result, buttons=Gtk.ButtonsType.OK)
        dialog.run()
        dialog.destroy()


if __name__ == "__main__":
    GLib.set_application_name("Router Logger")
    app = Gtk.Application(application_id="io.github.StarryEyedWanderer.RouterLogger")
    app.connect("activate", lambda a: (a.get_active_window() or Dashboard(a)).present())
    app.run()
