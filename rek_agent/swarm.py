"""Bounded, coverage-driven multi-agent orchestration.

A deterministic planner owns task creation and budgets. LLM workers never spawn
other workers directly. New assets and candidate findings wake the planner,
which deduplicates follow-up intents and records every transition for the UI.
"""
from __future__ import annotations

import ipaddress
import json
import threading
import time
import uuid
from collections import deque
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Deque, Dict, List, Optional

from .agent import AdaptiveAgent, AgentResult
from .config import AgentConfig
from .graph import KnowledgeGraph
from .providers import LLMClient
from .safety import ApprovalGate, Budget, NoiseGovernor, ScopeGate, hostname
from .skills import select_skills
from .tools import ToolRegistry, build_default_registry


@dataclass(frozen=True)
class Intent:
    id: str
    role: str
    skill: str
    goal: str
    asset_id: Optional[int] = None


@dataclass
class SwarmResult:
    run_id: str
    target: str
    stopped_reason: str
    tasks: List[dict]
    report: dict


INITIAL_TASKS = (
    ("surface-mapper", "attack-surface-mapping"),
    ("web-mapper", "web-app-mapping"),
    ("js-analyst", "js-secrets-triage"),
)


class SwarmOrchestrator:
    def __init__(
        self,
        graph: KnowledgeGraph,
        scope: ScopeGate,
        approval: Optional[ApprovalGate] = None,
        max_workers: int = 3,
        max_tasks: int = 24,
        max_total_tokens: int = 300_000,
        max_seconds: int = 3600,
        task_turns: int = 12,
        task_tools: int = 40,
        task_tokens: int = 50_000,
        workdir: str = ".",
        noise_profile: str = "balanced",
        allow_osint: bool = True,
        on_event: Optional[Callable[[str, dict], None]] = None,
        worker_factory: Optional[Callable[[Intent, str, Callable], AgentResult]] = None,
        client_factory: Optional[Callable[[Callable], LLMClient]] = None,
        registry: Optional[ToolRegistry] = None,
    ):
        if not scope.enforcing:
            raise ValueError("a positive target allowlist is required before starting a swarm")
        self.graph = graph
        self.scope = scope
        self.approval = approval or ApprovalGate()
        self.max_workers = min(max(1, max_workers), 16)
        self.max_tasks = min(max(1, max_tasks), 100)
        self.max_total_tokens = max_total_tokens
        self.max_seconds = max(0, max_seconds)
        self.task_turns = task_turns
        self.task_tools = task_tools
        self.task_tokens = task_tokens
        self.workdir = workdir
        self.governor = NoiseGovernor(noise_profile)
        self.allow_osint = allow_osint
        self._external_event = on_event or (lambda kind, data: None)
        self.worker_factory = worker_factory or self._default_worker
        self.client_factory = client_factory or (
            lambda emit: LLMClient(AgentConfig.load(), on_event=emit)
        )
        self.registry = registry or build_default_registry()
        self.run_id = "run-" + uuid.uuid4().hex[:12]
        self.target = ""
        self.status = "created"
        self.stop_event = threading.Event()
        self._lock = threading.RLock()
        self._planned = set()
        self._cap_hit = False
        self._total_tokens = 0
        self._report = {}

    def emit(self, kind: str, data: dict) -> None:
        payload = {"run_id": self.run_id, **data}
        self._external_event(kind, payload)

    def stop(self) -> None:
        self.stop_event.set()
        self.status = "stopping"
        self.emit("run_stopping", {"reason": "operator requested stop"})

    @staticmethod
    def base_url(target: str) -> str:
        raw = target.strip()
        if raw.startswith("*."):
            raw = raw[2:]
        if not raw.startswith(("http://", "https://")):
            try:
                is_ipv6 = ipaddress.ip_address(raw).version == 6
            except ValueError:
                is_ipv6 = False
            raw = "https://" + (f"[{raw}]" if is_ipv6 else raw)
        return raw.rstrip("/")

    def run(self, target: str) -> SwarmResult:
        if not self.scope.enforcing:
            raise ValueError("cannot run without positive scope")
        self.target = target
        self.status = "running"
        host = hostname(target).removeprefix("*.")
        try:
            ipaddress.ip_address(host)
            root_type = "ip"
        except ValueError:
            root_type = "root_domain"
        root_id = self.graph.add_asset(root_type, host, {"target": target})
        self.graph.log_event("swarm_start", {"run_id": self.run_id, "target": target})
        self.emit("swarm_start", {"target": target, "max_workers": self.max_workers})

        base = self.base_url(target)
        pending: Deque[Intent] = deque()
        for role, skill in INITIAL_TASKS:
            intent = self._new_intent(
                role, skill,
                f"{role}: assess only {base} ({host}) using the loaded methodology. "
                "Record assets and evidence-backed candidates; document coverage and limitations.",
                root_id,
            )
            if intent:
                pending.append(intent)

        running: Dict[Future, Intent] = {}
        stopped_reason = "complete"
        started = time.monotonic()

        def cancel_pending(reason: str) -> None:
            while pending:
                item = pending.popleft()
                self.graph.update_task(item.id, "cancelled", error=reason)

        with ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="rek-worker") as pool:
            while pending or running:
                expired = time.monotonic() - started >= self.max_seconds
                if expired:
                    stopped_reason = "wall-clock budget exhausted"
                    cancel_pending(stopped_reason)
                if self.stop_event.is_set():
                    stopped_reason = "operator stopped"
                    cancel_pending(stopped_reason)
                    if not running:
                        break
                while (
                    pending and len(running) < self.max_workers
                    and not self.stop_event.is_set() and not expired
                ):
                    exhausted = self._total_tokens >= self.max_total_tokens or (
                        not running and self._total_tokens + self.task_tokens > self.max_total_tokens
                    )
                    if exhausted:
                        stopped_reason = "whole-run token budget exhausted"
                        cancel_pending(stopped_reason)
                        break
                    # Reserve a full worker budget for every in-flight task so
                    # concurrent workers cannot collectively bypass the run cap.
                    if self._total_tokens + (len(running) + 1) * self.task_tokens > self.max_total_tokens:
                        break
                    intent = pending.popleft()
                    future = pool.submit(self._execute, intent)
                    running[future] = intent
                if not running:
                    continue
                done, _ = wait(list(running), timeout=1, return_when=FIRST_COMPLETED)
                for future in done:
                    intent = running.pop(future)
                    try:
                        future.result()
                    except Exception as exc:  # defensive: _execute normally records failures
                        self.graph.update_task(intent.id, "failed", error=str(exc))
                    self._plan_followups(pending, root_id, base)
            if running:
                wait(list(running))

        if self.stop_event.is_set():
            stopped_reason = "operator stopped"
        task_statuses = [task["status"] for task in self.graph.list_tasks()]
        if stopped_reason == "complete" and "failed" in task_statuses:
            stopped_reason = (
                "all workers failed"
                if not any(status in {"completed", "limited"} for status in task_statuses)
                else "completed with worker failures"
            )
        elif stopped_reason == "complete" and "limited" in task_statuses:
            stopped_reason = "completed with worker limits"
        elif stopped_reason == "complete" and self._cap_hit:
            stopped_reason = "completed with task cap"
        self.status = (
            "completed" if stopped_reason == "complete"
            else "completed_with_errors" if stopped_reason.startswith("completed with")
            else "stopped"
        )
        self._report = self.build_report(stopped_reason)
        self.graph.log_event("swarm_end", {"run_id": self.run_id, "stopped": stopped_reason})
        self.emit("swarm_end", {
            "stopped": stopped_reason,
            "tasks": self.graph.summary()["tasks_by_status"],
            "findings": self.graph.summary()["findings_by_status"],
        })
        return SwarmResult(self.run_id, target, stopped_reason, self.graph.list_tasks(), self._report)

    def _new_intent(
        self, role: str, skill: str, goal: str, asset_id: Optional[int], dedup: str = ""
    ) -> Optional[Intent]:
        key = (role, skill, asset_id, dedup)
        with self._lock:
            if key in self._planned:
                return None
            if len(self._planned) >= self.max_tasks:
                self._cap_hit = True
                return None
            self._planned.add(key)
        task_id = f"task-{len(self._planned):03d}-{uuid.uuid4().hex[:6]}"
        self.graph.add_task(task_id, self.run_id, role, skill, goal, asset_id)
        self.emit("task_queued", {
            "task_id": task_id, "role": role, "skill": skill, "asset_id": asset_id,
        })
        return Intent(task_id, role, skill, goal, asset_id)

    def _plan_followups(self, pending: Deque[Intent], root_id: int, base: str) -> None:
        # Newly mapped applications receive independent API and configuration passes.
        for asset in self.graph.list_assets("app"):
            for role, skill, goal in (
                (
                    "api-mapper", "api-recon",
                    f"Map documented and observed API surface for {asset['value']} only. "
                    "Record endpoints, methods and evidence; do not brute-force credentials.",
                ),
                (
                    "misconfiguration-analyst", "security-misconfiguration",
                    f"Review security-relevant configuration for {asset['value']} using bounded "
                    "read-only requests. Separate hardening observations from demonstrated impact.",
                ),
            ):
                intent = self._new_intent(role, skill, goal, asset["id"])
                if intent:
                    pending.append(intent)
        for asset in self.graph.list_assets("subdomain"):
            intent = self._new_intent(
                "takeover-reviewer", "subdomain-takeover-hunt",
                f"Review {asset['value']} for dangling DNS and a service-specific unclaimed "
                "resource fingerprint. Do not claim resources or contact provider infrastructure.",
                asset["id"],
            )
            if intent:
                pending.append(intent)
        for asset in self.graph.list_assets("endpoint"):
            intent = self._new_intent(
                "injection-reviewer", "injection-review",
                f"Review observed parameters at {asset['value']} only when a bounded read-only "
                "differential check is justified. Do not use destructive, time-delay, file-read, "
                "callback, or exploitation payloads; record a coverage gap when safe confirmation is unavailable.",
                asset["id"],
            )
            if intent:
                pending.append(intent)
        # Every candidate receives an independent evidence-review task. The
        # reviewer can challenge the claim but cannot change its status.
        candidates = [f for f in self.graph.list_findings() if f["status"] == "candidate"]
        for finding in candidates:
            finding_id = finding["id"]
            intent = self._new_intent(
                "evidence-reviewer", "finding-evidence",
                f"Review candidate finding ID {finding_id}. Check its evidence_id and verbatim "
                "quote against the captured exchange. Record gaps as facts; do not change status.",
                finding.get("asset_id") or root_id, dedup=f"finding:{finding_id}",
            )
            if intent:
                pending.append(intent)

    def _execute(self, intent: Intent) -> AgentResult:
        agent_id = f"agent-{intent.id}"
        self.graph.upsert_agent(agent_id, self.run_id, intent.role, "running", current_task=intent.id)
        self.graph.update_task(intent.id, "running", agent_id=agent_id)
        self.emit("agent_started", {
            "agent_id": agent_id, "task_id": intent.id, "role": intent.role, "skill": intent.skill,
        })

        def emit(kind: str, data: dict) -> None:
            self.emit(kind, {**data, "agent_id": agent_id, "task_id": intent.id, "role": intent.role})

        try:
            result = self.worker_factory(intent, agent_id, emit)
            tokens = result.input_tokens + result.output_tokens
            with self._lock:
                self._total_tokens += tokens
            if result.stopped_reason.startswith("llm_unavailable"):
                status = "failed"
            elif result.stopped_reason != "complete":
                status = "limited"
            else:
                status = "completed"
            self.graph.update_task(
                intent.id, status, result=result.final_text,
                turns=result.turns, tokens=tokens,
                error="" if status == "completed" else result.stopped_reason,
            )
            self.graph.upsert_agent(
                agent_id, self.run_id, intent.role, status,
                turns=result.turns, input_tokens=result.input_tokens,
                output_tokens=result.output_tokens,
            )
            self.emit("agent_finished", {
                "agent_id": agent_id, "task_id": intent.id, "status": status,
                "turns": result.turns, "tokens": tokens, "findings": len(result.findings),
            })
            return result
        except Exception as exc:
            self.graph.update_task(intent.id, "failed", error=str(exc))
            self.graph.upsert_agent(agent_id, self.run_id, intent.role, "failed")
            self.emit("agent_finished", {
                "agent_id": agent_id, "task_id": intent.id, "status": "failed", "error": str(exc),
            })
            raise

    def _default_worker(self, intent: Intent, agent_id: str, emit: Callable) -> AgentResult:
        skills = select_skills([intent.skill])
        if not skills:
            raise ValueError(f"required skill is not installed: {intent.skill}")
        client = self.client_factory(emit)
        agent = AdaptiveAgent(
            graph=self.graph, registry=self.registry, client=client,
            scope=self.scope, approval=self.approval,
            budget=Budget(
                max_turns=self.task_turns, max_tool_calls=self.task_tools,
                max_tokens=self.task_tokens,
            ),
            skills=skills, workdir=self.workdir, on_event=emit,
            governor=self.governor, agent_id=agent_id, task_id=intent.id, role=intent.role,
            allow_osint=self.allow_osint,
        )
        return agent.run(intent.goal)

    def snapshot(self) -> dict:
        return {
            "run_id": self.run_id, "target": self.target, "status": self.status,
            "max_workers": self.max_workers, "max_tasks": self.max_tasks,
            "task_cap_hit": self._cap_hit,
            "total_tokens": self._total_tokens, "token_budget": self.max_total_tokens,
            "max_seconds": self.max_seconds,
            "agents": self.graph.list_agents(), "tasks": self.graph.list_tasks(),
            "coverage": self.graph.coverage(),
        }

    def build_report(self, stopped_reason: str = "complete") -> dict:
        return {
            "schema_version": 1,
            "run_id": self.run_id,
            "target": self.target,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "stopped_reason": stopped_reason,
            "summary": self.graph.summary(),
            "coverage": self.graph.coverage(),
            "findings": self.graph.list_findings(),
            "tasks": self.graph.list_tasks(),
            "notice": (
                "Candidates are not confirmed vulnerabilities. Reproduce each item within the "
                "program's rules, mark the operator review status, and manually validate any report before submission."
            ),
        }

    def save_report(self, path: Optional[str | Path] = None) -> Path:
        if not self._report:
            self._report = self.build_report(self.status)
        output = Path(path) if path else Path(self.graph.path).parent / f"{self.run_id}-report.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(self._report, indent=2, ensure_ascii=False), encoding="utf-8")
        return output
