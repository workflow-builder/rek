"""Local discovery of open notebook windows and recently completed notebook commands."""

from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time

HEARTBEAT_MS = 3000
WINDOW_TTL = 15
COMMAND_TTL = 300
VIEWS = {
    "home": "Notebook open", "evidence": "Viewing evidence", "finding": "Viewing note",
    "draft": "Drafting note", "review": "Reviewing note", "import": "Choosing file",
    "audit": "Viewing history", "quality": "Viewing quality", "export": "Viewing preview",
    "references": "Viewing references",
}
COMMANDS = {
    "init": "Notebook created", "import": "File imported", "show": "Evidence viewed",
    "note": "Note drafted", "review": "Review recorded", "export": "Export previewed",
    "audit": "History viewed", "evidence": "Evidence listed", "findings": "Notes listed",
}
ERRORS = (OSError, sqlite3.Error, ValueError)


@contextmanager
def registry():
    directory = os.environ.get("REK_SESSION_HOME")
    if directory == "off":
        raise ValueError("Local session sharing is disabled by REK_SESSION_HOME.")
    root = Path(directory) if directory else Path.home() / ".rek-notebooks"
    root.mkdir(mode=0o700, exist_ok=True)
    db = root / "presence.sqlite"
    for path, check in ((root, stat.S_ISDIR), (db, stat.S_ISREG)):
        if path == db:
            try:
                os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            except FileExistsError:
                pass
        meta = path.lstat()
        if not check(meta.st_mode) or (os.name == "posix" and
                                      (meta.st_uid != os.getuid() or meta.st_mode & 0o077)):
            raise ValueError("The REK session directory and database must be private and owned by you.")
    conn = sqlite3.connect(db, timeout=.3)
    try:
        conn.row_factory = sqlite3.Row
        with conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS clients (
                id TEXT PRIMARY KEY, root TEXT NOT NULL, kind TEXT NOT NULL, task TEXT NOT NULL,
                evidence TEXT, changed REAL NOT NULL, expires REAL NOT NULL)""")
            conn.execute("DELETE FROM clients WHERE expires <= ?", (time.time(),))
            yield conn
    finally:
        conn.close()


def clients():
    with registry() as conn:
        return conn.execute("SELECT * FROM clients ORDER BY kind DESC, changed DESC").fetchall()


def _publish(key, root, kind, task, evidence, changed, lifetime):
    try:
        with registry() as conn:
            conn.execute("INSERT OR REPLACE INTO clients VALUES (?,?,?,?,?,?,?)",
                         (key, str(root), kind, task, evidence, changed, time.time() + lifetime))
        return True
    except ERRORS:
        # The notebook can always be used independently of the monitor.
        return False


def completed(directory, command):
    """Coalesce short-lived commands by notebook. Never store command arguments."""
    if command in COMMANDS:
        root = Path(directory).absolute()
        _publish("cli:" + str(root), root, "cli", command, None, time.time(), COMMAND_TTL)


class Window:
    def __init__(self):
        self.id = secrets.token_hex(16)
        self.root = None

    def show(self, directory, task="home", evidence=None):
        if task not in VIEWS:
            raise ValueError("Unknown notebook view")
        self.root = Path(directory).absolute()
        self.task, self.evidence = task, evidence
        self.changed = time.time()
        return self.pulse()

    def pulse(self):
        if self.root is not None:
            return _publish(self.id, self.root, "window", self.task, self.evidence,
                            self.changed, WINDOW_TTL)
        return True

    def close(self):
        if self.root is None:
            return
        self.root = None
        try:
            with registry() as conn:
                conn.execute("DELETE FROM clients WHERE id=?", (self.id,))
        except ERRORS:
            pass  # A missed close also expires after WINDOW_TTL.
