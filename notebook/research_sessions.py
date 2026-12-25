"""Read-only local session monitor for REK research notebooks."""

import argparse
import json
import os
import secrets
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import time
from datetime import datetime

EVENTS = {
    "workspace_created": "open", "evidence_imported": "import",
    "finding_drafted": "draft", "human_review_confirmed": "review",
    "local_export_preview": "preview",
}
FORMATS = {"md", "txt", "csv", "log", "json"}
MAX_FILES = 10_000
MAX_EVENTS = 5_000
MAX_SESSIONS = 24


def private_database(directory):
    root = Path(directory)
    db = root / "workspace.sqlite"
    for path, check in ((root, stat.S_ISDIR), (db, stat.S_ISREG)):
        meta = path.lstat()
        if not check(meta.st_mode):
            raise ValueError("Select a notebook directory with a regular workspace.sqlite file.")
        if os.name == "posix" and (meta.st_uid != os.getuid() or meta.st_mode & 0o077):
            raise ValueError("Select a private notebook owned by you.")
    return db.resolve()


def session(db, aliases, *, file_ids=None):
    """Use a consistent transaction. No evidence body, path or note text is read."""
    conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=2)
    try:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
        row = conn.execute("SELECT name FROM workspace LIMIT 1").fetchone()
        if not row:
            raise ValueError("Notebook not initialized.")
        name = row[0]
        files = []
        if file_ids is None:
            file_ids = {}
        records = conn.execute("""
            SELECT e.id, e.digest, e.label, count(f.id),
                   sum(CASE WHEN f.status='reviewed' THEN 1 ELSE 0 END)
            FROM evidence AS e LEFT JOIN findings AS f ON f.evidence_id=e.id
            GROUP BY e.id ORDER BY e.created, e.id LIMIT ?
        """, (MAX_FILES + 1,))
        for key, digest, label, notes, reviewed in records:
            if len(files) >= MAX_FILES:
                raise ValueError("Notebook exceeds the 10,000 file display limit.")
            # Digest equality is used only locally. Expose short, snapshot-specific IDs.
            alias = aliases.setdefault(digest, len(aliases) + 1)
            file_ids[key] = alias
            suffix = Path(label).suffix.lower().lstrip(".")
            files.append([alias, suffix if suffix in FORMATS else "txt", notes, reviewed])
        events = []
        records = conn.execute("""
            SELECT a.at, a.event, coalesce(f.evidence_id, a.reference)
            FROM audit AS a LEFT JOIN findings AS f ON a.reference=f.id
            ORDER BY a.rowid DESC LIMIT ?
        """, (MAX_EVENTS + 1,))
        for at, kind, ref in records:
            if kind in EVENTS:
                events.append([int(datetime.fromisoformat(at).timestamp()), EVENTS[kind], file_ids.get(ref)])
        return dict(name=name, files=files, events=events[:MAX_EVENTS], truncated=len(events) > MAX_EVENTS)
    finally:
        conn.close()


def snapshot(directories, *, aliases=None):
    if not 1 <= len(directories) <= MAX_SESSIONS:
        raise ValueError("Choose 1 to 24 notebooks.")
    databases = [private_database(d) for d in directories]
    if len(set(databases)) != len(databases):
        raise ValueError("Select each notebook only once.")
    if aliases is None:
        aliases = {}
    sessions = [session(db, aliases) for db in databases]
    return {"version": 1, "at": int(time.time()), "sessions": sessions}


def html_view(payload):
    """Package an offline snapshot without including any external resources."""
    assets = Path(__file__).resolve().parent / "session_map"
    document = (assets / "index.html").read_text(encoding="utf-8")
    style = (assets / "monitor.css").read_text(encoding="utf-8")
    script = (assets / "monitor.js").read_text(encoding="utf-8")
    nonce = secrets.token_hex(16)
    document = document.replace("'self'", f"'nonce-{nonce}'")
    document = document.replace('<link rel="stylesheet" href="monitor.css">',
                                f'<style nonce="{nonce}">{style}</style>')
    document = document.replace('<script src="monitor.js" defer></script>', "")
    payload = payload.decode("utf-8").replace("<", "\\u003c")
    body = (f'<script type="application/json" id="session-data" nonce="{nonce}">{payload}</script>'
            f'<script nonce="{nonce}">{script}</script>')
    return document.replace("</body>", body + "</body>").encode("utf-8")


def save(path, data, replace=False):
    path = Path(path)
    if path.suffix.lower() not in (".json", ".html") or path.is_symlink():
        raise ValueError("Use a regular .json or .html output file.")
    if replace and path.suffix.lower() != ".json":
        raise ValueError("Only JSON feeds support updates.")
    payload = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(payload) > 12 * 1024 * 1024:
        raise ValueError("Snapshot exceeds 12 MiB. Select fewer notebooks.")
    if path.suffix.lower() == ".html":
        payload = html_view(payload)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
        if replace:
            os.replace(tmp, path)
        else:
            os.link(tmp, path)  # Publish complete data without overwriting another file.
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("notebooks", nargs="*", type=Path, help="Notebook directories to include")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true", help="Open an auto-updating local notebook map")
    mode.add_argument("--output", type=Path, help="New local .html dashboard or .json data file")
    parser.add_argument("--no-browser", action="store_true", help="Print the live URL without opening it")
    parser.add_argument("--watch", type=int, metavar="SECONDS", help="Refresh the snapshot until Ctrl+C")
    args = parser.parse_args(argv)
    if args.live and args.watch is not None:
        parser.error("--live already refreshes automatically.")
    if args.no_browser and not args.live:
        parser.error("--no-browser requires --live.")
    if not args.live and not args.notebooks:
        parser.error("--output requires at least one notebook.")
    if args.watch is not None and args.watch < 2:
        parser.error("Choose a refresh interval of at least two seconds.")
    if args.watch and args.output.suffix.lower() != ".json":
        parser.error("Use a .json output for --watch.")
    try:
        if args.live:
            from research_live import serve
            return serve(args.notebooks, open_browser=not args.no_browser)
        aliases = {}
        save(args.output, snapshot(args.notebooks, aliases=aliases))
        if args.output.suffix.lower() == ".html":
            print(f"Open {args.output.resolve()} to view this snapshot.")
            return 0
        print(f"Open {Path(__file__).parent / 'session_map' / 'index.html'} and choose {args.output.name}.", flush=True)
        if args.watch:
            print("Updating local session data. Press Ctrl+C to stop.", flush=True)
            last = args.output.stat()
            while True:
                time.sleep(args.watch)
                current = args.output.stat()
                if (current.st_dev, current.st_ino, current.st_mtime_ns) != (last.st_dev, last.st_ino, last.st_mtime_ns):
                    raise ValueError("The output was replaced externally. Monitoring stopped.")
                save(args.output, snapshot(args.notebooks, aliases=aliases), replace=True)
                last = args.output.stat()
        return 0
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"Session map: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
