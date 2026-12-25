"""Thread-safe local state for autonomous research runs.

The asset graph records what exists. Tasks, events and exchanges record how it
was explored. Findings link back to evidence and remain candidates until an
operator reviews them. SQLite keeps the first version self-contained; the
storage boundary is intentionally small enough to move to PostgreSQL later.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import List, Optional

ASSET_TYPES = {"root_domain", "subdomain", "ip", "service", "app", "endpoint", "other"}
SEVERITIES = ["info", "low", "medium", "high", "critical"]
FINDING_STATUSES = {"candidate", "needs_review", "verified", "rejected", "fixed", "duplicate"}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    data TEXT DEFAULT '{}',
    created REAL NOT NULL,
    UNIQUE(type, value)
);
CREATE TABLE IF NOT EXISTS asset_edges (
    parent_id INTEGER NOT NULL,
    child_id INTEGER NOT NULL,
    relation TEXT NOT NULL,
    UNIQUE(parent_id, child_id, relation)
);
CREATE TABLE IF NOT EXISTS facts (
    id INTEGER PRIMARY KEY,
    content TEXT NOT NULL,
    source TEXT DEFAULT '',
    asset_id INTEGER,
    agent_id TEXT DEFAULT '',
    task_id TEXT DEFAULT '',
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS exchanges (
    id INTEGER PRIMARY KEY,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    request TEXT NOT NULL,
    response TEXT NOT NULL,
    response_sha256 TEXT NOT NULL,
    agent_id TEXT DEFAULT '',
    task_id TEXT DEFAULT '',
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT DEFAULT 'info',
    detail TEXT DEFAULT '',
    evidence TEXT DEFAULT '',
    evidence_id INTEGER,
    asset_id INTEGER,
    status TEXT DEFAULT 'candidate',
    verification TEXT DEFAULT 'unverified',
    review_note TEXT DEFAULT '',
    agent_id TEXT DEFAULT '',
    task_id TEXT DEFAULT '',
    fingerprint TEXT DEFAULT '',
    root_cause TEXT DEFAULT '',
    duplicate_of INTEGER,
    confidence REAL DEFAULT 0,
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL,
    current_task TEXT DEFAULT '',
    model TEXT DEFAULT '',
    turns INTEGER DEFAULT 0,
    input_tokens INTEGER DEFAULT 0,
    output_tokens INTEGER DEFAULT 0,
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    role TEXT NOT NULL,
    skill TEXT DEFAULT '',
    goal TEXT NOT NULL,
    status TEXT NOT NULL,
    asset_id INTEGER,
    agent_id TEXT DEFAULT '',
    result TEXT DEFAULT '',
    error TEXT DEFAULT '',
    turns INTEGER DEFAULT 0,
    tokens INTEGER DEFAULT 0,
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    data TEXT DEFAULT '{}',
    agent_id TEXT DEFAULT '',
    task_id TEXT DEFAULT '',
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS hypotheses (
    id INTEGER PRIMARY KEY,
    statement TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    rationale TEXT DEFAULT '',
    competition_group TEXT DEFAULT '',
    asset_id INTEGER,
    source TEXT DEFAULT '',
    agent_id TEXT DEFAULT '',
    task_id TEXT DEFAULT '',
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS experiments (
    id INTEGER PRIMARY KEY,
    hypothesis_id INTEGER,
    task_id TEXT DEFAULT '',
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'planned',
    verdict TEXT DEFAULT '',
    rationale TEXT DEFAULT '',
    next_step TEXT DEFAULT '',
    baseline_evidence_id INTEGER,
    test_evidence_id INTEGER,
    control_evidence_id INTEGER,
    agent_id TEXT DEFAULT '',
    created REAL NOT NULL,
    updated REAL NOT NULL,
    UNIQUE(task_id, name)
);
"""

# Databases created by the 0.1 prototype need additive migrations.
_COLUMNS = {
    "facts": {"agent_id": "TEXT DEFAULT ''", "task_id": "TEXT DEFAULT ''"},
    "findings": {
        "evidence_id": "INTEGER",
        "status": "TEXT DEFAULT 'candidate'",
        "verification": "TEXT DEFAULT 'unverified'",
        "review_note": "TEXT DEFAULT ''",
        "agent_id": "TEXT DEFAULT ''",
        "task_id": "TEXT DEFAULT ''",
        "fingerprint": "TEXT DEFAULT ''",
        "root_cause": "TEXT DEFAULT ''",
        "duplicate_of": "INTEGER",
        "confidence": "REAL DEFAULT 0",
        "updated": "REAL DEFAULT 0",
    },
    "events": {"agent_id": "TEXT DEFAULT ''", "task_id": "TEXT DEFAULT ''"},
}


class KnowledgeGraph:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, timeout=10)
        self.db.row_factory = sqlite3.Row
        with self._lock:
            self.db.execute("PRAGMA foreign_keys=ON")
            if self.path != ":memory:":
                self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript(_SCHEMA)
            for table, columns in _COLUMNS.items():
                present = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
                for name, declaration in columns.items():
                    if name not in present:
                        self.db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")
            self.db.commit()

    def close(self) -> None:
        with self._lock:
            self.db.close()

    # --- assets -----------------------------------------------------------
    def add_asset(
        self, atype: str, value: str, data: Optional[dict] = None, parent_id: Optional[int] = None
    ) -> int:
        atype = atype if atype in ASSET_TYPES else "other"
        value = (value or "").strip()
        if not value:
            raise ValueError("asset value is required")
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO assets(type,value,data,created) VALUES(?,?,?,?) "
                "ON CONFLICT(type,value) DO UPDATE SET data=excluded.data RETURNING id",
                (atype, value, json.dumps(data or {}), time.time()),
            )
            asset_id = int(cur.fetchone()["id"])
            if parent_id is not None:
                self.db.execute(
                    "INSERT OR IGNORE INTO asset_edges(parent_id,child_id,relation) VALUES(?,?,?)",
                    (parent_id, asset_id, "contains"),
                )
            self.db.commit()
            return asset_id

    def list_assets(self, atype: Optional[str] = None) -> List[dict]:
        with self._lock:
            rows = (
                self.db.execute("SELECT * FROM assets WHERE type=? ORDER BY id", (atype,)).fetchall()
                if atype else self.db.execute("SELECT * FROM assets ORDER BY type,id").fetchall()
            )
            return [dict(r) for r in rows]

    # --- facts and captured observations ---------------------------------
    def add_fact(
        self, content: str, source: str = "", asset_id: Optional[int] = None,
        agent_id: str = "", task_id: str = "",
    ) -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO facts(content,source,asset_id,agent_id,task_id,created) VALUES(?,?,?,?,?,?)",
                (content, source, asset_id, agent_id, task_id, time.time()),
            )
            self.db.commit()
            return int(cur.lastrowid)

    def list_facts(self) -> List[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM facts ORDER BY id").fetchall()]

    def record_exchange(
        self, tool: str, target: str, request: dict, response: dict,
        agent_id: str = "", task_id: str = "",
    ) -> int:
        request_text = json.dumps(request, ensure_ascii=False, default=str)
        response_text = json.dumps(response, ensure_ascii=False, default=str)
        digest = hashlib.sha256(response_text.encode("utf-8")).hexdigest()
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO exchanges(tool,target,request,response,response_sha256,agent_id,task_id,created) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (tool, target, request_text, response_text, digest, agent_id, task_id, time.time()),
            )
            self.db.commit()
            return int(cur.lastrowid)

    def get_exchange(self, exchange_id: int) -> Optional[dict]:
        with self._lock:
            row = self.db.execute("SELECT * FROM exchanges WHERE id=?", (exchange_id,)).fetchone()
            if not row:
                return None
            item = dict(row)
            item["request"] = json.loads(item["request"])
            item["response"] = json.loads(item["response"])
            return item

    def list_exchanges(self, limit: int = 200, offset: int = 0) -> List[dict]:
        limit = min(max(1, int(limit)), 500)
        offset = max(0, int(offset))
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM exchanges ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
            output = []
            for row in rows:
                item = dict(row)
                item["request"] = json.loads(item["request"])
                item["response"] = json.loads(item["response"])
                output.append(item)
            return output

    def exchange_targets(self) -> List[tuple]:
        """Captured request count per target."""
        with self._lock:
            return [tuple(row) for row in self.db.execute(
                "SELECT target,COUNT(*) FROM exchanges GROUP BY target"
            )]

    def exchange_activity(self, limit: int = 2000) -> List[list]:
        """Newest exchange times as [task_id, created], oldest first, without bodies."""
        with self._lock:
            rows = self.db.execute(
                "SELECT task_id,created FROM exchanges ORDER BY id DESC LIMIT ?", (max(1, int(limit)),)
            ).fetchall()
        return [[row["task_id"], row["created"]] for row in reversed(rows)]

    # --- findings ---------------------------------------------------------
    def add_finding(
        self, title: str, severity: str = "info", detail: str = "", evidence: str = "",
        asset_id: Optional[int] = None, status: str = "candidate", evidence_id: Optional[int] = None,
        agent_id: str = "", task_id: str = "", fingerprint: str = "", root_cause: str = "",
        duplicate_of: Optional[int] = None, confidence: float = 0,
    ) -> int:
        severity = severity if severity in SEVERITIES else "info"
        status = status if status in FINDING_STATUSES else "candidate"
        now = time.time()
        if evidence_id is not None and not self.get_exchange(evidence_id):
            raise ValueError("evidence_id does not reference a captured exchange")
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO findings(title,severity,detail,evidence,evidence_id,asset_id,status,"
                "verification,agent_id,task_id,fingerprint,root_cause,duplicate_of,confidence,created,updated) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (title, severity, detail, evidence, evidence_id, asset_id, status,
                 "unverified", agent_id, task_id, fingerprint, root_cause,
                 duplicate_of, float(confidence), now, now),
            )
            self.db.commit()
            return int(cur.lastrowid)

    def update_finding_status(
        self, finding_id: int, status: str, note: str = "", reviewer: str = "operator"
    ) -> None:
        if status not in FINDING_STATUSES:
            raise ValueError(f"unsupported finding status: {status}")
        verification = "verified" if status == "verified" else "unverified"
        with self._lock:
            cur = self.db.execute(
                "UPDATE findings SET status=?,verification=?,review_note=? WHERE id=?",
                (status, verification, f"{reviewer}: {note}" if note else reviewer, finding_id),
            )
            if not cur.rowcount:
                raise ValueError("unknown finding")
            self.db.commit()
        self.log_event("finding_review", {
            "finding_id": finding_id, "status": status, "reviewer": reviewer, "note": note,
        })

    def annotate_finding(self, finding_id: int, fields: dict) -> None:
        with self._lock:
            row = self.db.execute("SELECT detail FROM findings WHERE id=?", (finding_id,)).fetchone()
            if not row:
                raise ValueError("unknown finding")
            try:
                detail = json.loads(row["detail"] or "{}")
                if not isinstance(detail, dict):
                    detail = {"description": str(detail)}
            except ValueError:
                detail = {"description": row["detail"]}
            detail.update(fields)
            encoded = json.dumps(detail, ensure_ascii=False, default=str)
            self.db.execute(
                "UPDATE findings SET detail=?,updated=? WHERE id=?",
                (encoded[:60_000], time.time(), finding_id),
            )
            self.db.commit()

    def get_finding(self, finding_id: int) -> Optional[dict]:
        with self._lock:
            row = self.db.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
            return dict(row) if row else None

    def list_findings(self) -> List[dict]:
        with self._lock:
            rows = [dict(r) for r in self.db.execute("SELECT * FROM findings").fetchall()]
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        rows.sort(key=lambda r: (rank.get(r["severity"], 0), r["id"]), reverse=True)
        return rows

    # --- agents, tasks and exploration -----------------------------------
    def upsert_agent(self, agent_id: str, run_id: str, role: str, status: str, **fields) -> None:
        now = time.time()
        with self._lock:
            self.db.execute(
                "INSERT INTO agents(id,run_id,role,status,created,updated) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status,updated=excluded.updated",
                (agent_id, run_id, role, status, now, now),
            )
            allowed = {"current_task", "model", "turns", "input_tokens", "output_tokens", "status"}
            assignments = [f"{key}=?" for key in fields if key in allowed]
            if assignments:
                values = [fields[key] for key in fields if key in allowed]
                self.db.execute(
                    f"UPDATE agents SET {','.join(assignments)},updated=? WHERE id=?",
                    (*values, now, agent_id),
                )
            self.db.commit()

    def list_agents(self) -> List[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM agents ORDER BY created,id")]

    def add_task(
        self, task_id: str, run_id: str, role: str, skill: str, goal: str,
        asset_id: Optional[int] = None,
    ) -> None:
        now = time.time()
        with self._lock:
            self.db.execute(
                "INSERT INTO tasks(id,run_id,role,skill,goal,status,asset_id,created,updated) "
                "VALUES(?,?,?,?,?,'queued',?,?,?)",
                (task_id, run_id, role, skill, goal, asset_id, now, now),
            )
            self.db.commit()

    def update_task(self, task_id: str, status: str, **fields) -> None:
        allowed = {"agent_id", "result", "error", "turns", "tokens"}
        values = {k: v for k, v in fields.items() if k in allowed}
        columns = ", ".join(f"{key}=?" for key in values)
        with self._lock:
            self.db.execute(
                f"UPDATE tasks SET status=?{',' if columns else ''}{columns},updated=? WHERE id=?",
                (status, *values.values(), time.time(), task_id),
            )
            self.db.commit()

    def list_tasks(self) -> List[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM tasks ORDER BY created,id")]

    def log_event(
        self, kind: str, data: Optional[dict] = None, agent_id: str = "", task_id: str = ""
    ) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO events(kind,data,agent_id,task_id,created) VALUES(?,?,?,?,?)",
                (kind, json.dumps(data or {}, default=str), agent_id, task_id, time.time()),
            )
            self.db.commit()

    def list_events(self, limit: int = 500) -> List[dict]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def search_events(self, query: str, limit: int = 30, exclude_agent: str = "") -> List[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM events WHERE data LIKE ? AND agent_id != ? ORDER BY id DESC LIMIT ?",
                (f"%{query}%", exclude_agent, min(max(1, limit), 100)),
            ).fetchall()
            return [dict(r) for r in rows]

    def coverage(self) -> List[dict]:
        with self._lock:
            rows = self.db.execute(
                "SELECT a.id,a.type,a.value,"
                "COUNT(DISTINCT CASE WHEN t.status='completed' THEN t.id END) completed_tasks,"
                "COUNT(DISTINCT f.id) findings "
                "FROM assets a "
                "LEFT JOIN tasks t ON t.asset_id=a.id "
                "LEFT JOIN findings f ON f.asset_id=a.id "
                "GROUP BY a.id ORDER BY a.type,a.id"
            ).fetchall()
            return [
                {**dict(r), "state": "tested" if r["completed_tasks"] else "untested"}
                for r in rows
            ]

    # --- hypotheses, experiments and adjudication -------------------------
    def add_hypothesis(
        self, statement: str, rationale: str = "", asset_id: Optional[int] = None,
        competition_group: str = "", source: str = "planner", agent_id: str = "", task_id: str = "",
    ) -> int:
        statement = statement.strip()
        if not statement:
            raise ValueError("hypothesis statement is required")
        now = time.time()
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO hypotheses(statement,status,rationale,competition_group,asset_id,source,"
                "agent_id,task_id,created,updated) VALUES(?,'open',?,?,?,?,?,?,?,?)",
                (statement, rationale, competition_group[:160], asset_id, source, agent_id, task_id, now, now),
            )
            self.db.commit()
            return int(cur.lastrowid)

    def update_hypothesis(self, hypothesis_id: int, status: str, rationale: str) -> None:
        if status not in {"open", "supported", "contradicted", "inconclusive", "closed"}:
            raise ValueError("unsupported hypothesis status")
        with self._lock:
            cur = self.db.execute(
                "UPDATE hypotheses SET status=?,rationale=?,updated=? WHERE id=?",
                (status, rationale[:4000], time.time(), hypothesis_id),
            )
            if not cur.rowcount:
                raise ValueError("unknown hypothesis")
            self.db.commit()

    def list_hypotheses(self) -> List[dict]:
        with self._lock:
            return [dict(row) for row in self.db.execute("SELECT * FROM hypotheses ORDER BY id")]

    def add_experiment(
        self, name: str, kind: str, hypothesis_id: Optional[int] = None, task_id: str = "",
        agent_id: str = "", next_step: str = "",
    ) -> int:
        now = time.time()
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO experiments(hypothesis_id,task_id,name,kind,status,next_step,agent_id,created,updated) "
                "VALUES(?,?,?,?,'planned',?,?,?,?) "
                "ON CONFLICT(task_id,name) DO UPDATE SET hypothesis_id=excluded.hypothesis_id,"
                "kind=excluded.kind,next_step=excluded.next_step,updated=excluded.updated RETURNING id",
                (hypothesis_id, task_id, name[:300], kind[:120], next_step[:2000], agent_id, now, now),
            )
            experiment_id = int(cur.fetchone()["id"])
            self.db.commit()
            return experiment_id

    def complete_experiment(
        self, task_id: str, verdict: str, rationale: str, *, name: Optional[str] = None,
        baseline_evidence_id: Optional[int] = None, test_evidence_id: Optional[int] = None,
        control_evidence_id: Optional[int] = None, next_step: str = "", agent_id: str = "",
    ) -> None:
        if verdict not in {"negative", "observation", "candidate", "reproduced", "inconclusive", "failed"}:
            raise ValueError("unsupported experiment verdict")
        with self._lock:
            if name is None:
                rows = self.db.execute(
                    "SELECT * FROM experiments WHERE task_id=? AND status IN ('planned','running')", (task_id,)
                ).fetchall()
            else:
                rows = self.db.execute(
                    "SELECT * FROM experiments WHERE task_id=? AND name=?", (task_id, name)
                ).fetchall()
            for row in rows:
                status = "failed" if verdict == "failed" else "completed"
                self.db.execute(
                    "UPDATE experiments SET status=?,verdict=?,rationale=?,next_step=?,"
                    "baseline_evidence_id=COALESCE(?,baseline_evidence_id),"
                    "test_evidence_id=COALESCE(?,test_evidence_id),"
                    "control_evidence_id=COALESCE(?,control_evidence_id),agent_id=?,updated=? WHERE id=?",
                    (status, verdict, rationale[:4000], next_step[:2000], baseline_evidence_id,
                     test_evidence_id, control_evidence_id, agent_id, time.time(), row["id"]),
                )
                if row["hypothesis_id"] is not None:
                    hypothesis_status = {
                        "candidate": "supported", "reproduced": "supported", "negative": "contradicted",
                        "observation": "inconclusive", "inconclusive": "inconclusive", "failed": "open",
                    }[verdict]
                    current = self.db.execute(
                        "SELECT status FROM hypotheses WHERE id=?", (row["hypothesis_id"],)
                    ).fetchone()
                    # A negative experiment must not erase independent positive proof.
                    if current and not (current["status"] == "supported" and hypothesis_status == "contradicted"):
                        self.db.execute(
                            "UPDATE hypotheses SET status=?,rationale=?,updated=? WHERE id=?",
                            (hypothesis_status, rationale[:4000], time.time(), row["hypothesis_id"]),
                        )
            self.db.commit()

    def fail_experiments(self, task_id: str, rationale: str, agent_id: str = "") -> None:
        with self._lock:
            self.db.execute(
                "UPDATE experiments SET status='failed',verdict='failed',rationale=?,agent_id=?,updated=? "
                "WHERE task_id=? AND status IN ('planned','running')",
                (rationale[:4000], agent_id, time.time(), task_id),
            )
            self.db.commit()

    def start_experiments(self, task_id: str, agent_id: str = "") -> None:
        with self._lock:
            self.db.execute(
                "UPDATE experiments SET status='running',verdict='',rationale='',agent_id=?,updated=? "
                "WHERE task_id=?",
                (agent_id, time.time(), task_id),
            )
            self.db.commit()

    def list_experiments(self) -> List[dict]:
        with self._lock:
            return [dict(row) for row in self.db.execute("SELECT * FROM experiments ORDER BY id")]

    # --- summary ----------------------------------------------------------
    def summary(self) -> dict:
        with self._lock:
            def count(table: str) -> int:
                return int(self.db.execute(f"SELECT COUNT(*) c FROM {table}").fetchone()["c"])

            def grouped(table: str, column: str) -> dict:
                return {
                    r[column]: r["n"] for r in self.db.execute(
                        f"SELECT {column},COUNT(*) n FROM {table} GROUP BY {column}"
                    ).fetchall()
                }

            return {
                "assets": count("assets"),
                "assets_by_type": grouped("assets", "type"),
                "facts": count("facts"),
                "exchanges": count("exchanges"),
                "findings": count("findings"),
                "findings_by_severity": grouped("findings", "severity"),
                "findings_by_status": grouped("findings", "status"),
                "agents_by_status": grouped("agents", "status"),
                "tasks_by_status": grouped("tasks", "status"),
                "hypotheses": count("hypotheses"),
                "hypotheses_by_status": grouped("hypotheses", "status"),
                "experiments": count("experiments"),
                "experiments_by_status": grouped("experiments", "status"),
            }
