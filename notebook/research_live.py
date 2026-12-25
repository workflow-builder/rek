"""Read-only loopback view of REK's local research notebooks."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import chain
import json
from pathlib import Path
import secrets
import threading
import time
import webbrowser

from research_presence import COMMANDS, ERRORS, VIEWS, clients
from research_sessions import MAX_SESSIONS, private_database, session


def _stamp(db):
    # SQLite commits normally change the main file. Also include WAL commits.
    def version(path):
        st = path.stat()
        return st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size
    try:
        wal = version(Path(str(db) + "-wal"))
    except FileNotFoundError:
        wal = None
    return version(db), wal


class LiveFeed:
    """Keep aliases stable across joins, leaves and updates in one monitor run."""

    def __init__(self, pinned=()):
        self.pinned = list(dict.fromkeys(private_database(path) for path in pinned))
        if len(self.pinned) > MAX_SESSIONS:
            raise ValueError("Pin at most 24 notebooks.")
        self.notebooks, self.windows, self.aliases = {}, {}, {}
        self.cache = {}
        self.lock = threading.Lock()
        self.previous = None
        self.revision = 0

    def _groups(self):
        groups = {}
        skipped = set()
        pinned = ((db.parent, None) for db in self.pinned)
        registered = ((row["root"], row) for row in clients())
        for root, row in chain(pinned, registered):
            try:
                db = private_database(root)
            except ERRORS:
                skipped.add(str(root))
                continue
            if db not in groups and len(groups) >= MAX_SESSIONS:
                skipped.add(str(db.parent))
                continue
            entries = groups.setdefault(db, [])
            if row is not None:
                entries.append(row)
        return groups, len(skipped)

    def _notebook(self, db, entries):
        stamp = _stamp(db)
        if db not in self.cache or self.cache[db][0] != stamp:
            file_ids = {}
            data = session(db, self.aliases, file_ids=file_ids)
            self.cache[db] = stamp, data, file_ids
        _, data, file_ids = self.cache[db]
        number = self.notebooks.setdefault(db, len(self.notebooks) + 1)
        windows = []
        command = None
        for row in entries:
            task = row["task"]
            if row["kind"] == "window" and task in VIEWS:
                window = self.windows.setdefault(row["id"], len(self.windows) + 1)
                windows.append(dict(id=window, task=VIEWS[task], file=file_ids.get(row["evidence"])))
            elif row["kind"] == "cli" and task in COMMANDS:
                command = dict(task=COMMANDS[task], at=int(row["changed"]))
        return dict(data, id=number, windows=windows, command=command, pinned=db in self.pinned)

    def read(self):
        with self.lock:
            groups, skipped = self._groups()
            rows = []
            for db, entries in groups.items():
                try:
                    rows.append(self._notebook(db, entries))
                except ERRORS + (TypeError, OverflowError):
                    skipped += 1
                    self.cache.pop(db, None)
            for db in self.cache.keys() - groups.keys():
                del self.cache[db]
            rows.sort(key=lambda row: row["id"])
            current = dict(version=1, sessions=rows, skipped=skipped)
            if current != self.previous:
                self.previous = current
                self.revision += 1
            return dict(current, at=int(time.time()), revision=self.revision)


def _assets():
    base = Path(__file__).resolve().parent / "session_map"
    document = (base / "index.html").read_text(encoding="utf-8")
    document = document.replace('<html lang="en"', '<html lang="en" data-live')
    document = document.replace("default-src 'none';", "default-src 'none'; connect-src 'self';")
    document = document.replace("Demo replay", "Connecting").replace("Fictional notebook activity", "Waiting for REK")
    return {"": ("text/html", document.encode()),
            "monitor.css": ("text/css", (base / "monitor.css").read_bytes()),
            "monitor.js": ("text/javascript", (base / "monitor.js").read_bytes())}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Keep the per-launch private URL out of access logs.

    def do_GET(self):
        server = self.server
        if (self.headers.get("Host") != server.host or
                self.headers.get("Origin", server.origin) != server.origin or
                self.headers.get("Sec-Fetch-Site") not in (None, "none", "same-origin") or
                not self.path.startswith(server.prefix)):
            return self.send_error(404)
        key = self.path[len(server.prefix):]
        if key == "state":
            try:
                state = server.feed.read()
                revision = str(state["revision"])
                if self.headers.get("X-REK-Revision") == revision:
                    return self.reply(204, "application/json", b"", state["at"])
                body = json.dumps(state, separators=(",", ":")).encode()
                if len(body) > 12 * 1024 * 1024:
                    return self.send_error(413)
                return self.reply(200, "application/json", body, state["at"])
            except ERRORS:
                return self.send_error(503)
        if key in server.assets:
            return self.reply(200, *server.assets[key])
        self.send_error(404)

    def reply(self, status, mime, data, at=None):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if at is not None:
            self.send_header("X-REK-Time", str(at))
        if status != 204:
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)


class LiveMonitor:
    def __init__(self, pinned=()):
        clients()  # Check registry access before opening a listener.
        feed, assets = LiveFeed(pinned), _assets()
        server = self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.feed, server.assets = feed, assets
        server.host = "127.0.0.1:" + str(server.server_port)
        server.origin = "http://" + server.host
        server.prefix = "/" + secrets.token_urlsafe(24) + "/"
        self.url = server.origin + server.prefix
        self.thread = threading.Thread(target=server.serve_forever, args=(.1,), daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


def serve(pinned, *, open_browser=True):
    monitor = LiveMonitor(pinned)
    try:
        print(f"REK live map · {monitor.url}\nPress Ctrl+C to stop.", flush=True)
        if open_browser:
            webbrowser.open(monitor.url)
        while monitor.thread.is_alive():
            monitor.thread.join(1)
    finally:
        monitor.close()
    return 0
