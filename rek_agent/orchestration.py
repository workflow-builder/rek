"""ARTEX-style goal store (prove_goal loop), exploration queries and coverage ledger.

Tools are local metadata operations on REK's own graph and durable queue (active=False
so they never touch network targets). Goal closure is evidence-gated: prove_goal only
accepts findings that have already passed verbatim evidence and independent review.
"""
from __future__ import annotations

import json
import re
import threading
import time
from typing import Optional

GOAL_STATES = {"unmet", "proven", "infeasible"}

_STORES: dict[int, "GoalStore"] = {}
_LOCK = threading.Lock()


class GoalStore:
    def __init__(self, graph):
        self.graph = graph
        self._lock = threading.Lock()
        self._goals: dict[str, dict] = {}
        self.constraints: list[str] = []
        self._seq = 0
        try:
            for ev in graph.list_events():
                if ev.get("kind") == "goal_store_state" and isinstance(ev.get("data"), dict):
                    data = ev["data"]
                    self._goals = dict(data.get("goals") or {})
                    self.constraints = list(data.get("constraints") or [])
                    self._seq = int(data.get("seq") or len(self._goals))
        except Exception:
            pass

    def _persist(self) -> None:
        try:
            self.graph.log_event("goal_store_state", {
                "goals": self._goals, "constraints": self.constraints, "seq": self._seq,
            })
        except Exception:
            pass

    def set_goals(self, goals: list, constraints: Optional[list] = None, replace: bool = False) -> list[dict]:
        with self._lock:
            if replace:
                self._goals = {}
                self._seq = 0
            for item in goals:
                title = item.get("title") if isinstance(item, dict) else str(item)
                title = str(title or "").strip()
                if not title:
                    continue
                self._seq += 1
                gid = f"g{self._seq}"
                self._goals[gid] = {
                    "goal_id": gid, "title": title[:600],
                    "vuln_class": str((item.get("vuln_class") if isinstance(item, dict) else "") or "")[:80],
                    "status": "unmet", "created": time.time(),
                }
            if constraints is not None:
                self.constraints = [str(c)[:500] for c in constraints if str(c).strip()][:40]
            self._persist()
            return list(self._goals.values())

    def add_constraints(self, constraints: list, mode: str = "merge") -> list[str]:
        with self._lock:
            vals = [str(c)[:500] for c in (constraints or []) if str(c).strip()]
            self.constraints = vals[:40] if mode == "replace" else list(dict.fromkeys(self.constraints + vals))[:60]
            self._persist()
            return list(self.constraints)

    def prove_goal(self, goal_id: str, reason: str = "", finding_id: Optional[int] = None, evidence_ids: Optional[list] = None) -> dict:
        with self._lock:
            goal = self._goals.get(goal_id)
            if not goal:
                raise ValueError(f"unknown goal_id: {goal_id}")
            if finding_id is None:
                raise ValueError("prove_goal requires finding_id from an evidence-reviewed finding (not raw target text or unreviewed claims)")
            finding = self.graph.get_finding(int(finding_id))
            if not finding:
                raise ValueError(f"finding #{finding_id} not found")
            if finding["status"] not in {"needs_review", "verified"}:
                raise ValueError(
                    f"finding #{finding_id} has status '{finding['status']}' — prove_goal requires a finding that has passed "
                    "verbatim evidence check and independent validation (status needs_review or verified)"
                )
            detail = json.loads(finding.get("detail") or "{}")
            iv = detail.get("independent_validation") or {}
            bound_eids = list(dict.fromkeys([finding.get("evidence_id")] + list(evidence_ids or []) + [iv.get("test_evidence_id"), iv.get("baseline_evidence_id")] + list(detail.get("traffic_refs") or [])))
            bound_eids = [int(e) for e in bound_eids if e is not None]
            valid_eids = [e for e in bound_eids if self.graph.get_exchange(int(e)) is not None]
            if not valid_eids:
                raise ValueError("prove_goal requires at least one bound captured exchange evidence_id")
            goal.update({
                "status": "proven", "finding_id": int(finding_id), "reason": str(reason)[:1200],
                "evidence_ids": valid_eids[:20], "proven_at": time.time(),
            })
            self._persist()
            return dict(goal)

    def all_proven(self) -> bool:
        with self._lock:
            return bool(self._goals) and all(g["status"] in {"proven", "infeasible"} for g in self._goals.values())

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "goals": list(self._goals.values())[:30],
                "constraints": self.constraints[:30],
                "unmet_count": sum(1 for g in self._goals.values() if g["status"] == "unmet"),
            }


def get_goal_store(graph) -> GoalStore:
    with _LOCK:
        store = _STORES.get(id(graph))
        if store is None or store.graph is not graph:
            store = GoalStore(graph)
            _STORES[id(graph)] = store
        return store


def get_coverage_ledger(graph) -> dict:
    """Rebuild structured coverage ledger from graph events (survives restarts)."""
    ledger: dict[str, dict] = {}
    try:
        for ev in graph.list_events():
            if ev.get("kind") != "coverage_recorded" or not isinstance(ev.get("data"), dict):
                continue
            d = ev["data"]
            asset = str(d.get("asset") or "")
            if not asset:
                continue
            entry = ledger.setdefault(asset, {"asset": asset, "parameters": [], "methods": [], "wordlists": [], "notes": [], "updates": 0})
            entry["parameters"] = sorted(set(entry["parameters"]) | set(d.get("parameters") or []))[:80]
            entry["methods"] = sorted(set(entry["methods"]) | set(d.get("methods") or []))[:15]
            if d.get("wordlist"):
                entry["wordlists"] = sorted(set(entry["wordlists"]) | {str(d["wordlist"])})[:10]
            if d.get("notes"):
                entry["notes"] = (entry["notes"] + [str(d["notes"])[:200]])[-5:]
            entry["updates"] += 1
    except Exception:
        pass
    items = sorted(ledger.values(), key=lambda e: e["asset"])
    return {"assets_tracked": len(items), "items": items[:20]}


def register_orchestration_tools(reg) -> None:
    from .tools import Tool, ToolError

    def _set_goals(args: dict, ctx) -> str:
        raw_goals = args.get("goals") or []
        if isinstance(raw_goals, str):
            raw_goals = [line.strip() for line in raw_goals.splitlines() if line.strip()]
        if not isinstance(raw_goals, list):
            raise ToolError("goals must be a list of strings or {title, vuln_class} objects")
        store = get_goal_store(ctx.graph)
        goals = store.set_goals(raw_goals[:20], args.get("constraints"), replace=bool(args.get("replace", False)))
        return json.dumps({"goals": goals, "constraints": store.constraints}, indent=2)

    def _add_constraints(args: dict, ctx) -> str:
        constraints = args.get("constraints") or []
        if isinstance(constraints, str):
            constraints = [constraints]
        store = get_goal_store(ctx.graph)
        updated = store.add_constraints(constraints, mode=str(args.get("mode") or "merge"))
        return json.dumps({"constraints": updated}, indent=2)

    def _prove_goal(args: dict, ctx) -> str:
        store = get_goal_store(ctx.graph)
        finding_id = args.get("finding_id")
        goal = store.prove_goal(
            str(args.get("goal_id") or ""), str(args.get("reason") or ""),
            finding_id=int(finding_id) if finding_id is not None else None,
            evidence_ids=args.get("evidence_ids"),
        )
        ctx.graph.log_event("goal_proven", goal, agent_id=ctx.agent_id, task_id=ctx.task_id)
        ctx.on_event("goal_proven", goal)
        return json.dumps({"proven": goal, "all_goals_closed": store.all_proven()}, indent=2)

    def _task_brief(args: dict, ctx) -> str:
        goals = get_goal_store(ctx.graph).snapshot()
        summary = ctx.graph.summary()
        findings = [
            {"id": f["id"], "title": f["title"][:140], "status": f["status"], "severity": f["severity"], "root_cause": f.get("root_cause", "")}
            for f in ctx.graph.list_findings()[:12]
        ]
        facts = [{"content": f.get("content", "")[:260], "source": f.get("source", "")} for f in ctx.graph.list_facts()[-12:]]
        health = []
        hm = getattr(ctx.research_http, "health_monitor", None)
        if hm is not None:
            health = hm.snapshot()
        brief = {
            "goals_and_constraints": goals, "graph_summary": summary,
            "findings": findings, "recent_facts": facts,
            "target_health_paused": health, "coverage_ledger": get_coverage_ledger(ctx.graph)["items"][:10],
        }
        return json.dumps(brief, ensure_ascii=False)[:20_000]

    def _traffic_search(args: dict, ctx) -> str:
        limit = max(1, min(int(args.get("limit") or 15), 40))
        q = str(args.get("q") or "").strip()
        host_filter = str(args.get("host") or "").strip().lower()
        status_filter = args.get("status")
        con = ctx.graph.db
        rows = con.execute("SELECT id, target, response, tool FROM exchanges ORDER BY id DESC LIMIT 3000").fetchall()
        out = []
        for row in rows:
            eid = int(row[0])
            target = str(row[1] or "")
            if host_filter and host_filter not in target.lower():
                continue
            try:
                resp = json.loads(row[2]) if isinstance(row[2], str) else (row[2] or {})
            except ValueError:
                resp = {}
            st = resp.get("status")
            if status_filter is not None and int(st or 0) != int(status_filter):
                continue
            preview = str(resp.get("body_preview") or "")
            if q and q.lower() not in target.lower() and q.lower() not in preview.lower():
                continue
            method = ""
            ex = ctx.graph.get_exchange(eid)
            if ex and isinstance(ex.get("request"), dict):
                method = ex["request"].get("method", "")
            elif ex and isinstance(ex.get("request"), str):
                try:
                    method = json.loads(ex["request"]).get("method", "")
                except ValueError:
                    pass
            out.append({"evidence_id": eid, "method": method or "GET", "url": target[:240], "status": st, "preview": preview[:500]})
            if len(out) >= limit:
                break
        return json.dumps({"count": len(out), "exchanges": out}, ensure_ascii=False, indent=2)[:20_000]

    def _search_worker_traces(args: dict, ctx) -> str:
        q = str(args.get("q") or "").lower()
        task_id = str(args.get("task_id") or "")
        limit = max(1, min(int(args.get("limit") or 15), 40))
        con = ctx.graph.db
        rows = con.execute("SELECT kind, substr(data,1,1500), agent_id, task_id, created FROM events WHERE kind IN ('tool_call','tool_result','assistant') ORDER BY id DESC LIMIT 3000").fetchall()
        out = []
        for kind, data, agent_id, tid, created in rows:
            if task_id and tid != task_id:
                continue
            if q and q not in str(data).lower():
                continue
            out.append({"kind": kind, "task_id": tid, "agent_id": agent_id, "data": str(data)[:600]})
            if len(out) >= limit:
                break
        return json.dumps({"count": len(out), "traces": out}, ensure_ascii=False, indent=2)[:18_000]

    def _node_detail(args: dict, ctx) -> str:
        tid = str(args.get("task_id") or args.get("intent_id") or "").strip()
        if not tid:
            raise ToolError("task_id is required")
        con = ctx.graph.db
        row = con.execute("SELECT id, role, skill, status, substr(goal,1,1500), substr(result,1,2500), substr(error,1,500) FROM tasks WHERE id=?", (tid,)).fetchone()
        if not row:
            raise ToolError(f"task not found: {tid}")
        exs = [int(r[0]) for r in con.execute("SELECT id FROM exchanges WHERE task_id=? ORDER BY id LIMIT 30", (tid,)).fetchall()]
        finds = [{"id": f["id"], "title": f["title"][:140], "status": f["status"]} for f in ctx.graph.list_findings() if f.get("task_id") == tid][:10]
        return json.dumps({"task_id": row[0], "role": row[1], "skill": row[2], "status": row[3], "goal": row[4], "result": row[5], "error": row[6], "exchange_evidence_ids": exs, "findings": finds}, ensure_ascii=False, indent=2)

    def _record_coverage(args: dict, ctx) -> str:
        asset = str(args.get("asset") or args.get("url") or "").strip()
        if not asset:
            raise ToolError("asset or url is required")
        entry = {
            "asset": asset[:300],
            "parameters": [str(p)[:80] for p in (args.get("parameters") or [])][:40],
            "methods": [str(m).upper()[:12] for m in (args.get("methods") or [])][:10],
            "wordlist": str(args.get("wordlist") or "")[:120],
            "notes": str(args.get("notes") or "")[:400],
            "task_id": ctx.task_id, "recorded_at": time.time(),
        }
        ctx.graph.log_event("coverage_recorded", entry, agent_id=ctx.agent_id, task_id=ctx.task_id)
        return json.dumps({"recorded": True, "ledger_summary": get_coverage_ledger(ctx.graph)}, ensure_ascii=False, indent=2)[:12_000]

    def _record_finding_traffic_refs(args: dict, ctx) -> str:
        """Record candidate finding bound to multiple traffic_refs in reproduction order."""
        evidence_ids = [int(e) for e in (args.get("traffic_refs") or []) if e is not None]
        evidence = str(args.get("evidence") or "").strip()
        if not evidence or not evidence_ids:
            raise ToolError("evidence and at least one traffic_refs evidence_id are required")
        ctx_http = ctx.research_http
        primary_id = int(args.get("evidence_id") or evidence_ids[-1])
        if ctx_http is not None:
            captured = ctx_http.recorder.full_response(primary_id)
            headers_txt = "\n".join(f"{k}: {v}" for k, v in (captured.get("headers") or {}).items())
            body_txt = captured.get("body", b"").decode("utf-8", "replace")
            if evidence not in headers_txt and evidence not in body_txt:
                raise ToolError("evidence quote does not appear verbatim in cited primary evidence_id response")
        valid_refs = [e for e in evidence_ids if ctx.graph.get_exchange(e) is not None]
        if not valid_refs:
            raise ToolError("none of the traffic_refs exist in captured exchanges")
        title = str(args.get("title") or "Exploit finding")[:300]
        detail = dict(args.get("detail") or {}) if isinstance(args.get("detail"), dict) else {"description": str(args.get("detail") or "")}
        detail["traffic_refs"] = valid_refs[:20]
        for k in ("proof_basis", "measured_impact", "counterevidence", "poc_script_artifact"):
            if args.get(k) is not None:
                detail[k] = args[k] if k == "detail" else str(args[k])[:1500]
        detail.setdefault("limitations", "Candidate finding requiring operator review before any submission.")
        severity = str(args.get("severity") or "medium").lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "medium"
        fid = ctx.graph.add_finding(
            title=title, severity=severity, detail=json.dumps(detail, ensure_ascii=False),
            evidence=evidence[:500], evidence_id=primary_id, asset_id=ctx.default_asset_id,
            status="candidate", agent_id=ctx.agent_id, task_id=ctx.task_id,
            root_cause=str(args.get("root_cause") or title)[:120],
            confidence=float(args.get("confidence") or 0.75),
        )
        ctx.on_event("finding", {"id": fid, "title": title, "severity": severity, "status": "candidate"})
        return json.dumps({"finding_id": fid, "status": "candidate", "traffic_refs": valid_refs[:20], "note": "Candidate recorded with bound traffic_refs; runs through verbatim + independent evidence review."}, indent=2)

    reg.register(Tool("set_goals", "Register final verifiable research goals (deliverables, not attack steps) and optional explicit constraints.", {
        "type": "object", "properties": {"goals": {"type": "array"}, "constraints": {"type": "array"}, "replace": {"type": "boolean"}},
    }, _set_goals, active=False, source="goals", scope_freeform=False))

    reg.register(Tool("add_constraints", "Add hard operator-style operation constraints (concrete targets, not deictic words) applied to planner and workers.", {
        "type": "object", "properties": {"constraints": {"type": "array"}, "mode": {"type": "string", "enum": ["merge", "replace"]}},
        "required": ["constraints"],
    }, _add_constraints, active=False, source="constraints", scope_freeform=False))

    reg.register(Tool("prove_goal", "Mark a research goal proven ONLY with a finding_id that already passed verbatim and independent evidence validation (never raw target text).", {
        "type": "object", "properties": {"goal_id": {"type": "string"}, "finding_id": {"type": "integer"}, "reason": {"type": "string"}, "evidence_ids": {"type": "array"}},
        "required": ["goal_id", "finding_id"],
    }, _prove_goal, active=False, source="goals", scope_freeform=False))

    reg.register(Tool("task_brief", "Read shared goals, constraints, coverage ledger, findings, recent facts and target health pauses before choosing next steps.", {
        "type": "object", "properties": {},
    }, _task_brief, active=False, source="exploration-graph", scope_freeform=False))

    reg.register(Tool("traffic_search", "Search captured HTTP traffic by URL/body substring, host or status to find evidence_ids to cite in findings (traffic_refs).", {
        "type": "object", "properties": {"q": {"type": "string"}, "host": {"type": "string"}, "status": {"type": "integer"}, "limit": {"type": "integer"}},
    }, _traffic_search, active=False, source="traffic-store", scope_freeform=False))

    reg.register(Tool("search_worker_traces", "Search tool_call/tool_result/worker trace steps across workers (or within one task_id) to reuse observations and avoid duplicate work.", {
        "type": "object", "properties": {"q": {"type": "string"}, "task_id": {"type": "string"}, "limit": {"type": "integer"}},
    }, _search_worker_traces, active=False, source="traces", scope_freeform=False))

    reg.register(Tool("node_detail", "Get full goal, status, result, bound evidence IDs and findings of a worker task/intent by task_id.", {
        "type": "object", "properties": {"task_id": {"type": "string"}}, "required": ["task_id"],
    }, _node_detail, active=False, source="exploration-graph", scope_freeform=False))

    reg.register(Tool("record_coverage", "Record tested coverage dimensions for an asset/route (parameters, HTTP methods, wordlist, notes) into the shared coverage ledger.", {
        "type": "object", "properties": {
            "asset": {"type": "string"}, "url": {"type": "string"}, "parameters": {"type": "array"},
            "methods": {"type": "array"}, "wordlist": {"type": "string"}, "notes": {"type": "string"},
        },
    }, _record_coverage, active=False, source="coverage-ledger", scope_freeform=False))

    reg.register(Tool("report_exploit_finding", "Record a triggered, reproducible exploit candidate bound to multiple captured traffic_refs (evidence_ids in reproduction order), with PoC/measured impact/proof basis. Verbatim evidence required; independent review runs next.", {
        "type": "object", "properties": {
            "title": {"type": "string"}, "severity": {"type": "string"}, "root_cause": {"type": "string"},
            "evidence": {"type": "string"}, "evidence_id": {"type": "integer"}, "traffic_refs": {"type": "array"},
            "detail": {"type": "object"}, "measured_impact": {"type": "string"}, "proof_basis": {"type": "string"},
            "counterevidence": {"type": "string"}, "confidence": {"type": "number"},
        },
        "required": ["title", "evidence", "traffic_refs"],
    }, _record_finding_traffic_refs, active=True, autonomous=True, source="findings", scope_freeform=False))
