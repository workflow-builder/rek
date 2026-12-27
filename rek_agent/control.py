"""Durable SQLite run/intent scheduling with leases and recovery."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .dedup import negative_result_key
from .experiments import RequestSpec


@dataclass
class Intent:
    id: str
    run_id: str
    role: str
    skill: str
    goal: str
    asset_id: Optional[int]
    priority: float
    depends_on: list[str]
    dedup_key: str
    state: str
    attempts: int
    max_attempts: int
    lease_owner: str
    lease_expires: float
    result: str
    error: str
    created: float
    updated: float


_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    state TEXT NOT NULL,
    counters TEXT NOT NULL DEFAULT '{}',
    error TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS intents (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    role TEXT NOT NULL,
    skill TEXT NOT NULL,
    goal TEXT NOT NULL,
    asset_id INTEGER,
    priority REAL NOT NULL DEFAULT 0,
    depends_on TEXT NOT NULL DEFAULT '[]',
    dedup_key TEXT NOT NULL,
    state TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    lease_owner TEXT NOT NULL DEFAULT '',
    lease_expires REAL NOT NULL DEFAULT 0,
    result TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL,
    updated REAL NOT NULL,
    UNIQUE(run_id, dedup_key)
);
CREATE INDEX IF NOT EXISTS intent_claim_idx ON intents(run_id,state,priority,created);
CREATE TABLE IF NOT EXISTS negative_results (
    run_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    methodology TEXT NOT NULL,
    evidence_id INTEGER,
    outcome TEXT NOT NULL,
    created REAL NOT NULL,
    PRIMARY KEY(run_id, fingerprint)
);
"""


class DurableQueue:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, timeout=10)
        self.db.row_factory = sqlite3.Row
        with self._lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript(_SCHEMA)
            self.db.commit()

    def close(self):
        with self._lock:
            self.db.close()

    def create_run(self, target: str, run_id: Optional[str] = None) -> str:
        run_id = run_id or "run-" + uuid.uuid4().hex[:16]
        now = time.time()
        with self._lock:
            self.db.execute(
                "INSERT INTO runs(id,target,state,created,updated) VALUES(?,?,?,?,?)",
                (run_id, target, "running", now, now),
            )
            self.db.commit()
        return run_id

    def add_intent(
        self, run_id: str, role: str, skill: str, goal: str,
        asset_id: Optional[int] = None, priority: float = 0,
        depends_on: Optional[list[str]] = None, max_attempts: int = 3,
    ) -> tuple[str, bool]:
        if not goal.strip() or max_attempts < 1:
            raise ValueError("goal and positive max_attempts are required")
        depends_on = sorted(set(depends_on or []))
        dedup_key = f"{role}:{skill}:{asset_id}:{goal}"
        intent_id = "intent-" + uuid.uuid4().hex[:16]
        now = time.time()
        with self._lock:
            self._require_run(run_id)
            try:
                self.db.execute(
                    "INSERT INTO intents(id,run_id,role,skill,goal,asset_id,priority,depends_on,dedup_key,"
                    "state,max_attempts,created,updated) VALUES(?,?,?,?,?,?,?,?,?,'queued',?,?,?)",
                    (intent_id, run_id, role, skill, goal, asset_id, float(priority),
                     json.dumps(depends_on), dedup_key, max_attempts, now, now),
                )
                self.db.commit()
                return intent_id, True
            except sqlite3.IntegrityError:
                self.db.rollback()
                row = self.db.execute(
                    "SELECT id FROM intents WHERE run_id=? AND dedup_key=?", (run_id, dedup_key)
                ).fetchone()
                return row["id"], False

    def _require_run(self, run_id: str) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        if not row:
            raise ValueError("unknown run")
        return row

    def _intent(self, row: sqlite3.Row) -> Intent:
        value = dict(row)
        value["depends_on"] = json.loads(value["depends_on"])
        return Intent(**value)

    def _dependencies_complete(self, run_id: str, dependencies: list[str]) -> bool:
        for dependency in dependencies:
            row = self.db.execute(
                "SELECT state FROM intents WHERE id=? AND run_id=?", (dependency, run_id)
            ).fetchone()
            if not row or row["state"] != "completed":
                return False
        return True

    def recover_stale(self, run_id: Optional[str] = None, now: Optional[float] = None) -> int:
        now = now or time.time()
        with self._lock:
            if run_id:
                cur = self.db.execute(
                    "UPDATE intents SET state='queued',lease_owner='',lease_expires=0,updated=? "
                    "WHERE run_id=? AND state='running' AND lease_expires<=?",
                    (now, run_id, now),
                )
            else:
                cur = self.db.execute(
                    "UPDATE intents SET state='queued',lease_owner='',lease_expires=0,updated=? "
                    "WHERE state='running' AND lease_expires<=?", (now, now),
                )
            self.db.commit()
            return cur.rowcount

    def claim(self, run_id: str, worker: str, lease_seconds: float = 60) -> Optional[Intent]:
        if not worker:
            raise ValueError("worker is required")
        now = time.time()
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                run = self._require_run(run_id)
                if run["state"] != "running":
                    self.db.rollback()
                    return None
                self.db.execute(
                    "UPDATE intents SET state='queued',lease_owner='',lease_expires=0,updated=? "
                    "WHERE run_id=? AND state='running' AND lease_expires<=?",
                    (now, run_id, now),
                )
                rows = self.db.execute(
                    "SELECT * FROM intents WHERE run_id=? AND state='queued' AND attempts<max_attempts "
                    "ORDER BY priority DESC,created ASC LIMIT 100", (run_id,),
                ).fetchall()
                for row in rows:
                    dependencies = json.loads(row["depends_on"])
                    if not self._dependencies_complete(run_id, dependencies):
                        continue
                    updated = self.db.execute(
                        "UPDATE intents SET state='running',lease_owner=?,lease_expires=?,"
                        "attempts=attempts+1,updated=? WHERE id=? AND state='queued'",
                        (worker, now + lease_seconds, now, row["id"]),
                    )
                    if updated.rowcount:
                        self.db.commit()
                        return self.get_intent(row["id"])
                self.db.commit()
                return None
            except Exception:
                self.db.rollback()
                raise

    def get_intent(self, intent_id: str) -> Optional[Intent]:
        with self._lock:
            row = self.db.execute("SELECT * FROM intents WHERE id=?", (intent_id,)).fetchone()
            return self._intent(row) if row else None

    def heartbeat(self, intent_id: str, worker: str, lease_seconds: float = 60) -> bool:
        with self._lock:
            cur = self.db.execute(
                "UPDATE intents SET lease_expires=?,updated=? WHERE id=? AND state='running' AND lease_owner=?",
                (time.time() + lease_seconds, time.time(), intent_id, worker),
            )
            self.db.commit()
            return cur.rowcount == 1

    def complete(self, intent_id: str, worker: str, result: str = "") -> None:
        with self._lock:
            cur = self.db.execute(
                "UPDATE intents SET state='completed',result=?,error='',lease_owner='',lease_expires=0,updated=? "
                "WHERE id=? AND state='running' AND lease_owner=?",
                (result, time.time(), intent_id, worker),
            )
            if not cur.rowcount:
                raise ValueError("intent is not owned by this worker")
            self.db.commit()

    def fail(self, intent_id: str, worker: str, error: str, retry: bool = True) -> str:
        with self._lock:
            row = self.db.execute(
                "SELECT * FROM intents WHERE id=? AND state='running' AND lease_owner=?",
                (intent_id, worker),
            ).fetchone()
            if not row:
                raise ValueError("intent is not owned by this worker")
            state = "queued" if retry and row["attempts"] < row["max_attempts"] else "failed"
            self.db.execute(
                "UPDATE intents SET state=?,error=?,lease_owner='',lease_expires=0,updated=? WHERE id=?",
                (state, error[:8000], time.time(), intent_id),
            )
            self.db.commit()
            return state

    def retire_queued_roles(self, run_id: str, roles: set[str]) -> int:
        """Cancel unstarted legacy work without changing completed evidence."""
        if not roles:
            return 0
        placeholders = ",".join("?" for _ in roles)
        with self._lock:
            cur = self.db.execute(
                f"UPDATE intents SET state='cancelled',lease_owner='',lease_expires=0,updated=? "
                f"WHERE run_id=? AND state='queued' AND role IN ({placeholders})",
                (time.time(), run_id, *sorted(roles)),
            )
            self.db.commit()
            return cur.rowcount

    def pause(self, run_id: str) -> None:
        self._run_state(run_id, "paused")

    def resume(self, run_id: str) -> None:
        self._run_state(run_id, "running")

    def cancel(self, run_id: str) -> None:
        with self._lock:
            self._require_run(run_id)
            self.db.execute(
                "UPDATE intents SET state='cancelled',lease_owner='',lease_expires=0,updated=? "
                "WHERE run_id=? AND state='queued'", (time.time(), run_id),
            )
            self._run_state(run_id, "cancelled")

    def _run_state(self, run_id: str, state: str) -> None:
        with self._lock:
            self._require_run(run_id)
            self.db.execute("UPDATE runs SET state=?,updated=? WHERE id=?", (state, time.time(), run_id))
            self.db.commit()

    def finish(self, run_id: str, allow_task_failures: bool = False) -> str:
        with self._lock:
            counts = self.counts(run_id)
            if counts.get("running") or counts.get("queued"):
                return self._require_run(run_id)["state"]
            # A finished research run with a few failed sub-tasks (for example scope-blocked
            # model requests) completed its lifecycle; task errors stay visible in counts.
            state = "failed" if (counts.get("failed") and not allow_task_failures) else "completed"
            if counts.get("cancelled") and not counts.get("completed"):
                state = "cancelled"
            self._run_state(run_id, state)
            return state

    def counts(self, run_id: str) -> dict:
        with self._lock:
            self._require_run(run_id)
            return {
                row["state"]: row["n"] for row in self.db.execute(
                    "SELECT state,COUNT(*) n FROM intents WHERE run_id=? GROUP BY state", (run_id,)
                )
            }

    def increment(self, run_id: str, key: str, amount: int = 1) -> int:
        with self._lock:
            row = self._require_run(run_id)
            counters = json.loads(row["counters"])
            counters[key] = int(counters.get(key, 0)) + int(amount)
            self.db.execute(
                "UPDATE runs SET counters=?,updated=? WHERE id=?",
                (json.dumps(counters), time.time(), run_id),
            )
            self.db.commit()
            return counters[key]

    def record_negative(self, run_id: str, methodology: str, request: RequestSpec, evidence_id: int, outcome: str = "negative") -> str:
        fingerprint = negative_result_key(methodology, request)
        with self._lock:
            self._require_run(run_id)
            self.db.execute(
                "INSERT INTO negative_results(run_id,fingerprint,methodology,evidence_id,outcome,created) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT(run_id,fingerprint) DO UPDATE SET "
                "evidence_id=excluded.evidence_id,outcome=excluded.outcome,created=excluded.created",
                (run_id, fingerprint, methodology, evidence_id, outcome, time.time()),
            )
            self.db.commit()
            return fingerprint

    def has_negative(self, run_id: str, methodology: str, request: RequestSpec) -> bool:
        fingerprint = negative_result_key(methodology, request)
        with self._lock:
            row = self.db.execute(
                "SELECT 1 FROM negative_results WHERE run_id=? AND fingerprint=?",
                (run_id, fingerprint),
            ).fetchone()
            return row is not None

    def run_snapshot(self, run_id: str) -> dict:
        with self._lock:
            run = dict(self._require_run(run_id))
            run["counters"] = json.loads(run["counters"])
            run["intents"] = self.counts(run_id)
            return run

    def list_intents(self, run_id: str) -> list[Intent]:
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM intents WHERE run_id=? ORDER BY created,id", (run_id,)
            ).fetchall()
            return [self._intent(row) for row in rows]
