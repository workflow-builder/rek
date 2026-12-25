"""Standalone local evidence and disclosure notebook. No scanner, network or shell integration."""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from research_presence import completed

MAX_FILE = 256 * 1024
MAX_NOTE = 16 * 1024
ALLOWED = {".txt", ".md", ".json", ".csv", ".log"}
SECRET = re.compile(r"(?i)\b(password|passwd|secret|api[_ -]?key|access[_ -]?token|authorization)\s*[:=]\s*[^\r\n,;]+")
PRIVATE_KEY = re.compile(r"-----BEGIN [^-\n]*PRIVATE KEY-----.*?-----END [^-\n]*PRIVATE KEY-----", re.S)
SCHEMA = """
CREATE TABLE IF NOT EXISTS workspace (name TEXT NOT NULL, authorization TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence (id TEXT PRIMARY KEY, label TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, body TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, title TEXT NOT NULL, evidence_id TEXT NOT NULL REFERENCES evidence(id), first_line INTEGER NOT NULL, last_line INTEGER NOT NULL, observation TEXT NOT NULL, limitation TEXT NOT NULL, remediation TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('draft','reviewed')), created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (at TEXT NOT NULL, event TEXT NOT NULL, reference TEXT NOT NULL);
"""

def now():
    return datetime.now(timezone.utc).isoformat()

def redact(text):
    text = PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", text)
    return SECRET.sub(lambda m: m.group(1) + ": [REDACTED]", text)

def checked(value, name, limit=MAX_NOTE):
    value = value.strip()
    if not value or len(value) > limit:
        raise ValueError(f"{name} must contain 1 to {limit} characters")
    return redact(value)

class Workspace:
    def __init__(self, directory, create=False):
        root = Path(directory)
        if create:
            root.mkdir(mode=0o700, parents=False, exist_ok=False)
        if root.is_symlink() or not root.is_dir():
            raise ValueError("Workspace must be an existing non-symlink directory")
        if os.name == "posix":
            if root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
                raise ValueError("Workspace must be owned by you and private (0700)")
        self.root = root
        db = root / "workspace.sqlite"
        if create:
            fd = os.open(db, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        if db.is_symlink() or not db.is_file():
            raise ValueError("No workspace database")
        if os.name == "posix" and (db.stat().st_uid != os.getuid() or db.stat().st_mode & 0o077):
            raise ValueError("Database must be owned by you and private (0600)")
        self.db = sqlite3.connect(str(db))
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        if create:
            self.db.executescript(SCHEMA)
        elif not self.db.execute("SELECT 1 FROM workspace").fetchone():
            self.close()
            raise ValueError("Workspace has not been initialized")

    @classmethod
    def create(cls, directory, name, authorization):
        name = checked(name, "Workspace name", 200)
        authorization = checked(authorization, "Authorization note")
        obj = cls(directory, create=True)
        with obj.db:
            obj.db.execute("INSERT INTO workspace VALUES (?, ?, ?)", (name, authorization, now()))
            obj.audit("workspace_created", "")
        return obj

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self.db.close()

    def audit(self, event, reference):
        self.db.execute("INSERT INTO audit VALUES (?, ?, ?)", (now(), event, reference))

    def import_file(self, path, *, confirmed_sanitized=False):
        if not confirmed_sanitized:
            raise ValueError("Explicitly confirm the selected artifact is sanitized and authorized")
        path = Path(path)
        if path.suffix.lower() not in ALLOWED or path.is_symlink():
            raise ValueError("Select a regular UTF-8 text, Markdown, JSON, CSV or log file")
        # Open only the explicitly selected file; reject special files and large inputs.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
                raise ValueError("Artifact must be a regular file of at most 256 KiB")
            raw = f.read(MAX_FILE + 1)
        if len(raw) > MAX_FILE or b"\x00" in raw:
            raise ValueError("Artifact is too large or not plain text")
        body = redact(raw.decode("utf-8"))
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        existing = self.db.execute("SELECT id FROM evidence WHERE digest=?", (digest,)).fetchone()
        if existing:
            return existing["id"]
        key = uuid.uuid4().hex
        with self.db:
            self.db.execute("INSERT INTO evidence VALUES (?, ?, ?, ?, ?)", (key, checked(path.name, "Label", 200), digest, body, now()))
            self.audit("evidence_imported", key)
        return key

    def list_evidence(self):
        return [dict(r) for r in self.db.execute("SELECT id,label,digest,created FROM evidence ORDER BY created,id")]

    def evidence(self, key):
        r = self.db.execute("SELECT * FROM evidence WHERE id=?", (key,)).fetchone()
        if r is None:
            raise ValueError("Evidence does not exist in this workspace")
        return dict(r)

    def add_finding(self, title, evidence_id, first_line, last_line, observation, limitation, remediation):
        title = checked(title, "Title", 200)
        observation = checked(observation, "Observation")
        limitation = checked(limitation, "Limitations")
        remediation = checked(remediation, "Remediation")
        body = self.evidence(evidence_id)["body"].splitlines()
        if not 1 <= first_line <= last_line <= len(body):
            raise ValueError("Citation must reference existing evidence lines")
        key = uuid.uuid4().hex
        with self.db:
            self.db.execute("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?)",
                            (key,title,evidence_id,first_line,last_line,observation,limitation,remediation,now()))
            self.audit("finding_drafted", key)
        return key

    def list_findings(self):
        return [dict(r) for r in self.db.execute("SELECT * FROM findings ORDER BY created,id")]

    def review(self, key, *, confirmed=False):
        if not confirmed:
            raise ValueError("Human review confirmation required")
        with self.db:
            row = self.db.execute("SELECT status FROM findings WHERE id=?", (key,)).fetchone()
            if row is None:
                raise ValueError("Finding does not exist in this workspace")
            if row["status"] == "draft":
                self.db.execute("UPDATE findings SET status='reviewed' WHERE id=?", (key,))
                self.audit("human_review_confirmed", key)

    def audit_history(self):
        return [dict(r) for r in self.db.execute("SELECT at,event,reference FROM audit ORDER BY rowid")]

    def export(self):
        # Export only explicit human-reviewed summaries and citations, not full raw artifacts.
        results = self.list_findings()
        if not results or any(r["status"] != "reviewed" for r in results):
            raise ValueError("Review every finding before exporting; there must be at least one finding")
        meta = dict(self.db.execute("SELECT * FROM workspace").fetchone())
        output = {"workspace": meta, "status": "human-reviewed draft", "findings": []}
        for item in results:
            e = self.evidence(item["evidence_id"])
            body = e["body"].splitlines()
            record = dict(item)
            record["citation"] = {"file": e["label"], "sha256_of_sanitized_text": e["digest"],
                                  "first_line": item["first_line"], "last_line": item["last_line"]}
            record["citation"]["excerpt"] = "\n".join(body[item["first_line"]-1:item["last_line"]])
            output["findings"].append(record)
        with self.db:
            self.audit("local_export_preview", "")
        return output

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    create = sub.add_parser("init")
    create.add_argument("workspace")
    create.add_argument("--name", required=True)
    create.add_argument("--authorization", required=True)
    for command in ("import", "evidence", "findings", "show", "note", "review", "export", "audit"):
        q = sub.add_parser(command)
        q.add_argument("workspace")
        if command == "import":
            q.add_argument("file")
            q.add_argument("--confirm-sanitized", action="store_true")
        if command in ("show", "review"):
            q.add_argument("id")
        if command == "review":
            q.add_argument("--confirm-human-review", action="store_true")
        if command == "note":
            for key in ("title", "evidence-id", "observation", "limitation", "remediation"):
                q.add_argument("--"+key, required=True)
            q.add_argument("--first-line", type=int, required=True)
            q.add_argument("--last-line", type=int, required=True)
    a = p.parse_args(argv)
    try:
        if a.command == "init":
            with Workspace.create(a.workspace, a.name, a.authorization):
                print("Workspace created")
            completed(a.workspace, a.command)
            return 0
        with Workspace(a.workspace) as w:
            if a.command == "import":
                result = w.import_file(a.file, confirmed_sanitized=a.confirm_sanitized)
            elif a.command == "evidence":
                result = w.list_evidence()
            elif a.command == "show":
                result = w.evidence(a.id)
            elif a.command == "note":
                result = w.add_finding(a.title,a.evidence_id,a.first_line,a.last_line,a.observation,a.limitation,a.remediation)
            elif a.command == "findings":
                result = w.list_findings()
            elif a.command == "review":
                w.review(a.id, confirmed=a.confirm_human_review)
                result = "Review recorded"
            elif a.command == "audit":
                result = w.audit_history()
            else:
                result = w.export()
            print(json.dumps(result, ensure_ascii=True, indent=2))
        completed(a.workspace, a.command)
        return 0
    except (ValueError, OSError, sqlite3.Error) as err:
        print(f"Workspace error: {err}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
