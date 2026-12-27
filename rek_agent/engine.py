"""Durable, executable autonomous research runs."""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .artifacts import ArtifactStore
from .control import DurableQueue, Intent
from .dedup import FindingDeduplicator
from .execution import ExecutionEngine, ExecutionPolicy, ExecutionRequest, HostExecutor
from .experiments import RequestSpec
from .graph import KnowledgeGraph
from .http_client import ResearchHttpClient
from .programs import EngagementProfile, ExecutionProfile
from .recon import ReconEngine, ReconResult
from .reporting import MarkdownReporter
from .safety import ApprovalGate, Budget, NoiseGovernor, ScopeGate, hostname
from .web_methods import WebMethodEngine


@dataclass
class EngineConfig:
    workers: int = 3
    max_pages: int = 40
    max_depth: int = 3
    max_intents: int = 100
    lease_seconds: float = 60
    adaptive: bool = False
    max_hosts: int = 25
    research_rounds: int = 6
    task_turns: int = 6
    task_tools: int = 18
    task_tokens: int = 25_000
    max_total_tokens: int = 300_000


class ResearchEngine:
    METHOD_ROLES = {
        "xss-reviewer", "injection-reviewer", "redirect-reviewer",
        "cors-reviewer", "misconfiguration-analyst", "authorization-worker",
        "js-analyst", "api-differential", "exploit-mission", "exploit-script",
    }
    MODEL_ROLE_SKILLS = {
        "autonomous-researcher": "web-app-mapping",
        "evidence-challenger": "finding-evidence",
        "exploit-agent": "exploit-construction",
    }
    METHOD_ROLE_SKILLS = {
        "cors-reviewer": "api-recon",
        "redirect-reviewer": "client-side-security",
        "misconfiguration-analyst": "security-misconfiguration",
        "js-analyst": "api-recon",
        "api-differential": "api-recon",
        "exploit-mission": "exploit-construction",
    }
    PLANNER_ROLES = set(MODEL_ROLE_SKILLS) | set(METHOD_ROLE_SKILLS)
    ROLE_DEFAULT_SKILLS = {
        **MODEL_ROLE_SKILLS,
        **METHOD_ROLE_SKILLS,
        "xss-reviewer": "client-side-security",
        "injection-reviewer": "injection-review",
        "authorization-worker": "access-control-review",
        "surface-mapper": "attack-surface-mapping",
        "wildcard-mapper": "attack-surface-mapping",
        "exploit-script": "exploit-construction",
    }
    REDIRECT_PARAMETER_NAMES = {
        "next", "url", "redirect", "redirecturl", "redirect_url", "redirect_uri",
        "return", "returnurl", "return_url", "continue", "destination", "target",
        "partnerredirecturl", "callback", "return_to", "ref", "targeturl", "returnto",
        "rt", "redir", "dest",
    }

    def __init__(
        self, profile: EngagementProfile, run_dir: str | Path,
        config: Optional[EngineConfig] = None,
        on_event: Optional[Callable[[str, dict], None]] = None,
        planner=None,
    ):
        self.profile = profile
        self.run_dir = Path(run_dir).expanduser().resolve()
        self.run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.run_id = self.run_dir.name
        self.config = config or EngineConfig()
        self.graph = KnowledgeGraph(self.run_dir / "graph.db")
        self.queue = DurableQueue(self.run_dir / "control.db")
        self.store = ArtifactStore(self.run_dir / "artifacts")
        self.researcher = None
        from .guardian import RoutePortfolio, TargetHealthMonitor

        self.health = TargetHealthMonitor()
        self.routes = RoutePortfolio(self.graph)
        self._variant_spawned: set = set()
        self.operator_followup_only = False
        self.scope = profile.scope_gate()
        self.governor = NoiseGovernor(
            profile.rate.noise_profile, requests_per_second=profile.rate.requests_per_second,
            max_requests=profile.rate.max_requests,
        )
        self.http = ResearchHttpClient(
            self.graph, self.scope, self.store, self.governor,
            default_headers=profile.request_headers(), method_allowed=profile.allows_method,
            health_monitor=self.health,
        )
        self.recon = ReconEngine(self.graph, self.http)
        from .research_context import ResearchContext
        self.context = ResearchContext(profile, self.graph, self.scope, self.http)
        self.methods = WebMethodEngine(self.graph, self.http, self.queue, self.run_id)
        self.dedup = FindingDeduplicator(self.graph)
        self.on_event = on_event or (lambda kind, data: None)
        self.planner = planner
        self.stop_event = threading.Event()
        self.status = "created"
        self.recon_targets = []
        self._planned_keys = set()
        self._operator_keys = set()
        self._cap_logged_roles = set()
        self._challenged_findings = set()
        self._competition_debriefs = set()
        self._report = {}
        self._total_model_tokens = 0
        self._service_map = {}
        self._service_map_assets = -1
        self._research_questions = set()
        self._lock = threading.RLock()
        (self.run_dir / "workspace").mkdir(mode=0o700, exist_ok=True)
        self.host = HostExecutor(
            workspace_root=self.run_dir / "workspace",
            artifact_root=self.run_dir / "executions" / "host",
        )
        self.execution = ExecutionEngine(host=self.host)
        from .execution_gateway import ResearchExecutionGateway
        self.offline = ResearchExecutionGateway(
            self.run_dir / "workspace", self.run_dir / "executions" / "offline",
        )
        from .oob import OOBListener
        from .mcp_client import MCPManager
        self.oob = OOBListener()
        self.mcp = MCPManager.load()

    @classmethod
    def create(
        cls, profile: EngagementProfile, parent: str | Path,
        config: Optional[EngineConfig] = None, on_event=None, planner=None,
    ) -> "ResearchEngine":
        run_id = "run-" + uuid.uuid4().hex[:16]
        engine = cls(profile, Path(parent) / run_id, config, on_event, planner)
        profile.save(engine.run_dir / "profile.json", overwrite=True)
        config_path = engine.run_dir / "engine-config.json"
        config_path.write_text(json.dumps(vars(engine.config), indent=2), encoding="utf-8")
        os.chmod(config_path, 0o600)
        return engine

    @property
    def base_url(self) -> str:
        target = self.profile.target
        if target.startswith("*."):
            target = target[2:]
        if not target.startswith(("http://", "https://")):
            if ":" in target and target.count(":") > 1:
                target = f"https://[{target}]"
            else:
                target = "https://" + target
        return target.rstrip("/")

    def emit(self, kind: str, data: dict) -> None:
        self.on_event(kind, {"run_id": self.run_id, **data})

    def close(self) -> None:
        try:
            self.oob.stop()
            self.mcp.stop()
        except Exception:  # noqa: BLE001 - cleanup must never mask a real error
            pass
        self.graph.close()
        self.queue.close()

    def stop(self) -> None:
        self.stop_event.set()
        self._new_run()
        self.queue.cancel(self.run_id)
        self.status = "stopping"
        self.emit("run_stopping", {"reason": "operator requested stop"})

    def pause(self) -> None:
        self.queue.pause(self.run_id)
        self.emit("run_paused", {})

    def resume(self) -> None:
        self.queue.resume(self.run_id)
        self.stop_event.clear()
        self.emit("run_resumed", {})

    def _new_run(self) -> bool:
        try:
            self.queue.run_snapshot(self.run_id)
            return False
        except ValueError:
            self.queue.create_run(self.profile.target, self.run_id)
            return True

    def _seed_initial_intents(self) -> None:
        target_host = hostname(self.base_url)
        self._queue_intent(
            "surface-mapper", "attack-surface-mapping",
            {"url": self.base_url}, priority=100,
        )
        host_count = 1
        seen = {self.base_url.rstrip("/")}
        for entry in self.profile.in_scope:
            if entry.startswith("*."):
                self._queue_intent(
                    "wildcard-mapper", "attack-surface-mapping",
                    {"domain": entry[2:]}, priority=110,
                )
                continue
            host = hostname(entry)
            url = entry.rstrip("/") if entry.startswith(("http://", "https://")) else f"https://{host}"
            if url in seen or (not entry.startswith(("http://", "https://")) and host == target_host):
                continue
            if host_count >= self.config.max_hosts:
                continue
            seen.add(url)
            host_count += 1
            self._queue_intent(
                "surface-mapper", "attack-surface-mapping",
                {"url": url}, priority=90,
            )

    def run(self) -> dict:
        fresh = self._new_run()
        if self.stop_event.is_set():
            self.status = "cancelled"
            self._report = self.build_report(self.status)
            self.emit("swarm_end", {"stopped": self.status, "summary": self.graph.summary()})
            return self._report
        if not fresh:
            self.resume()
        self.status = "running"
        self.graph.log_event("engine_start", {"target": self.profile.target, "fresh": fresh})
        self.emit("swarm_start", {
            "target": self.profile.target, "execution": self.profile.execution.value,
            "fresh": fresh, "workers": self.config.workers,
        })
        try:
            followup = self.operator_followup_only and not fresh
            self.operator_followup_only = False
            if fresh or (not followup and not self.queue.list_intents(self.run_id)):
                self._seed_initial_intents()
            self._drain()
            if not followup:
                if self.config.adaptive and self.planner is not None:
                    self._prepare_adaptive_research()
                else:
                    self._plan_from_recon()
                self._drain()
            if not followup and self.config.adaptive and self.planner is not None:
                for round_number in range(1, self.config.research_rounds + 1):
                    self.emit("research_round", {"round": round_number, "limit": self.config.research_rounds})
                    challenged_before = self._plan_research_challenges()
                    self._drain()
                    proposed = self._adaptive_plan()
                    self._drain()
                    challenged_after = self._plan_research_challenges()
                    self._drain()
                    debriefed = self._debrief_competitions()
                    self._drain()
                    if not proposed and not challenged_before and not challenged_after and not debriefed:
                        break
            review_task = self._queue_intent(
                "evidence-reviewer", "finding-evidence", {"review": "all-candidates"}, priority=5,
            )
            self._drain()
            if review_task is None:
                self._review_evidence("evidence-reviewer-followup", "review-followup")
                self.emit("evidence_review_followup", self.graph.summary())
            if self._variant_spawned:
                # Bounded variant-analysis pass: test sibling parameters of proven defects, then validate.
                self._drain()
                self._review_evidence("evidence-reviewer-variant", "review-variant")
                self._drain()
            self._queue_intent("reporter", "research-report", {"format": "json+markdown"}, priority=1)
            self._drain()
            if self.stop_event.is_set():
                self.queue.cancel(self.run_id)
                final = "cancelled"
            else:
                final = self.queue.finish(self.run_id, allow_task_failures=True)
            self.status = final
            self._report = self.build_report(final)
            self.save_report()
            self.save_markdown()
            self.emit("swarm_end", {
                "stopped": final, "summary": self.graph.summary(),
                "tasks": self.queue.counts(self.run_id),
            })
            return self._report
        except Exception as exc:
            self.status = "failed"
            self.graph.log_event("engine_error", {"error": str(exc)})
            self.emit("stopped", {"reason": f"error: {exc}"})
            raise

    def _queue_intent(
        self, role: str, skill: str, goal: dict, priority: float = 0,
        depends_on: Optional[list[str]] = None, asset_id: Optional[int] = None,
    ) -> Optional[str]:
        goal_text = json.dumps(goal, sort_keys=True, ensure_ascii=False)
        key = (role, skill, goal_text)
        is_operator = bool(goal.get("operator"))
        with self._lock:
            if not is_operator:
                negative_request = self._negative_request(role, goal)
                if negative_request and self.queue.has_negative(self.run_id, role, negative_request):
                    self.graph.log_event("negative_result_reused", {"role": role, "goal": goal})
                    return None
            if key in self._planned_keys:
                return None
            reserved = 2 if self.config.max_intents >= 10 else 0
            research_cap = max(1, self.config.max_intents - reserved)
            recon_roles = {"surface-mapper", "wildcard-mapper", "evidence-reviewer", "reporter"}
            # Recon mappers and operator-submitted goals must not starve adaptive research
            # of the task budget (previously 10 surface mappers consumed all 12 intents).
            research_used = sum(
                1 for item in self._planned_keys
                if item[0] not in recon_roles and item not in self._operator_keys
            )
            if is_operator:
                # Operator goals are bounded by pending queue depth (backpressure against flooding),
                # never by how many goals completed earlier in the run's lifetime.
                counts = self.queue.counts(self.run_id)
                pending = int(counts.get("queued", 0)) + int(counts.get("running", 0))
                over_cap = pending >= max(64, self.config.max_intents)
            else:
                over_cap = role not in {"evidence-reviewer", "reporter"} and research_used >= research_cap
            if over_cap:
                if role not in self._cap_logged_roles:
                    self._cap_logged_roles.add(role)
                    self.graph.log_event("task_cap", {"role": role, "goal": goal})
                    self.emit("task_cap", {"role": role, "goal": goal})
                return None
            intent_id, created = self.queue.add_intent(
                self.run_id, role, skill, goal_text,
                asset_id=asset_id, priority=priority, depends_on=depends_on,
            )
            if not created:
                self._planned_keys.add(key)
                if is_operator:
                    self._operator_keys.add(key)
                return intent_id
            self._planned_keys.add(key)
            if is_operator:
                self._operator_keys.add(key)
            self.graph.add_task(intent_id, self.run_id, role, skill, goal_text, asset_id)
            if role in self.METHOD_ROLES | set(self.MODEL_ROLE_SKILLS) | {"surface-mapper", "wildcard-mapper"}:
                target = str(goal.get("objective") or goal.get("url") or goal.get("domain") or skill)
                statement = str(goal.get("hypothesis") or f"Can {skill} produce a new, evidence-backed result for {target}?")
                hypothesis_id = self.graph.add_hypothesis(
                    statement[:2000], rationale=str(goal.get("rationale", ""))[:2000],
                    asset_id=asset_id, competition_group=str(goal.get("competition_group", "")),
                    source="planner" if goal.get("rationale") else "coverage", task_id=intent_id,
                )
                experiment_id = self.graph.add_experiment(
                    name=str(goal.get("experiment") or skill), kind=role,
                    hypothesis_id=hypothesis_id, task_id=intent_id,
                    next_step=str(goal.get("next_step", "")),
                )
                self.emit("hypothesis", {
                    "hypothesis_id": hypothesis_id, "experiment_id": experiment_id,
                    "task_id": intent_id, "statement": statement,
                    "competition_group": goal.get("competition_group", ""),
                })
            self.emit("task_queued", {
                "task_id": intent_id, "role": role, "skill": skill,
                "priority": priority, "goal": goal,
            })
            return intent_id

    def enqueue_operator_goals(self, goals_text: str) -> list[str]:
        """Turn operator goal text into concrete, scope-checked research intents.

        Goals drive real queued work (JS/source-map analysis, observed-parameter
        reviewers, wildcard live/dead mapping, and safe read-only API differentials)
        instead of only updating profile notes.
        """
        from .researcher import PII_PATH_RE, STATIC_PATH_RE

        created_ids: list[str] = []
        lines = [line.strip() for line in (goals_text or "").splitlines() if line.strip()][:20]
        if not lines:
            return created_ids

        index = self._observed_url_index()
        observed_entries = [(host, path, entry) for (host, path), entry in sorted(index.items())]
        wildcard_domains = sorted({entry[2:] for entry in self.profile.in_scope if entry.startswith("*.")})

        def add(role: str, skill: str, goal: dict, priority: float = 95) -> None:
            if len(created_ids) >= 16:
                return
            if role in self.METHOD_ROLES and not self.profile.allows_active and role != "js-analyst":
                return
            payload = {**goal, "operator": True}
            intent_id = self._queue_intent(role, skill, payload, priority=priority, asset_id=goal.get("asset_id"))
            if intent_id:
                created_ids.append(intent_id)

        for line in lines:
            low = line.lower()
            urls = re.findall(r"https?://[^\s<>\"'`)\]]+", line)
            mentioned_hosts = [h.lower().rstrip(".") for h in re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", line)]
            js_targets: list[str] = []

            for raw_url in urls:
                clean_url = raw_url.rstrip(".,;)")
                if self.scope.check_targets([clean_url]):
                    self.graph.add_fact(
                        f"Operator goal URL skipped (outside approved program scope): {clean_url[:200]}",
                        source="operator-goal",
                    )
                    continue
                parsed = urlsplit(clean_url)
                origin = f"{parsed.scheme}://{parsed.netloc}"
                if origin not in js_targets:
                    js_targets.append(origin)
                if parsed.path and parsed.path != "/" and not re.search(r"\.(?:js|css|png|jpg|svg|map)$", parsed.path, re.I):
                    add("surface-mapper", "attack-surface-mapping", {"url": clean_url}, priority=115)

            for host in mentioned_hosts:
                if self.scope.check_targets([host]):
                    continue
                origin = "https://" + host
                if origin not in js_targets:
                    js_targets.append(origin)

            if "subdomain" in low or "sub-domain" in low or "live vs" in low or "live or dead" in low or "live and dead" in low:
                matched_wilds = [
                    wild for wild in wildcard_domains
                    if any(host == wild or host.endswith("." + wild) or wild.endswith("." + host) for host in mentioned_hosts)
                ]
                if not matched_wilds and (not mentioned_hosts or any(w in low for w in ("all", "target", "program", "scope", "points"))):
                    matched_wilds = wildcard_domains[:4]
                for domain in matched_wilds:
                    add("wildcard-mapper", "attack-surface-mapping",
                        {"domain": domain, "objective": line[:300]}, priority=125)
                    self.graph.add_fact(
                        f"Goal-driven subdomain discovery queued for *.{domain}: wildcard-mapper separates live applications from unresolved/blocked hosts.",
                        source="operator-goal",
                    )

            if not js_targets:
                for entry in self.profile.in_scope[:4]:
                    if entry.startswith("*."):
                        continue
                    candidate = entry if entry.startswith("http") else "https://" + entry
                    if not self.scope.check_targets([candidate]) and candidate not in js_targets:
                        js_targets.append(candidate)
                if not js_targets:
                    js_targets = [self.base_url]

            for target in js_targets[:2]:
                add("js-analyst", "api-recon", {
                    "url": target, "objective": line[:300],
                    "hypothesis": f"Client and source-map analysis tied to operator goal '{line[:110]}' identifies concrete service endpoints and trust boundaries to test.",
                    "experiment": "goal-js-analysis",
                    "next_step": "Select observed non-PII endpoints from extracted service clients for read-only differential verification.",
                }, priority=105)

            matched_specific = False
            if "redirect" in low:
                matched_specific = True
                count = 0
                for _host, _path, entry in observed_entries:
                    for param in sorted(set(entry["params"]) & self.REDIRECT_PARAMETER_NAMES):
                        add("redirect-reviewer", "client-side-security",
                            {"url": entry["urls"][0], "parameter": param}, priority=92)
                        count += 1
                        break
                    if count >= 4:
                        break
            if "cors" in low or "cross-origin" in low:
                matched_specific = True
                count = 0
                for _host, path, entry in observed_entries:
                    if re.search(r"/(?:api|v\d+|services?)/|/profile$", path, re.I):
                        add("cors-reviewer", "api-recon", {"url": entry["urls"][0]}, priority=90)
                        count += 1
                        if count >= 4:
                            break
            if "xss" in low or "cross-site scripting" in low or "cross site scripting" in low:
                matched_specific = True
                count = 0
                for _host, _path, entry in observed_entries:
                    params = [
                        p for p in sorted(entry["params"])
                        if p not in self.REDIRECT_PARAMETER_NAMES and not p.startswith("__cf")
                    ]
                    if params:
                        add("xss-reviewer", "client-side-security",
                            {"url": entry["urls"][0], "parameter": params[0]}, priority=90)
                        count += 1
                        if count >= 4:
                            break
            if "sqli" in low or "sql injection" in low:
                matched_specific = True
                count = 0
                for _host, path, entry in observed_entries:
                    params = [p for p in sorted(entry["params"]) if not p.startswith("__cf")]
                    if params and not PII_PATH_RE.search(path):
                        add("injection-reviewer", "injection-review",
                            {"url": entry["urls"][0], "parameter": params[0]}, priority=88)
                        count += 1
                        if count >= 3:
                            break

            want_api = (not matched_specific) or any(
                k in low for k in ("api", "auth", "bypass", "idor", "access", "traversal", "directory", "path", "token", "sso", "config", "endpoint", "privilege", "tenant")
            )
            if want_api and self.profile.allows_active:
                added_api = 0
                # Prefer API/service routes that carry observed parameters or API path shapes.
                ranked = sorted(
                    observed_entries,
                    key=lambda item: (
                        not bool(re.search(r"/(?:api|v\d+|services?|public)/", item[1], re.I)),
                        not bool(item[2]["params"]),
                        len(item[1]),
                    ),
                )
                for _host, path, entry in ranked:
                    if STATIC_PATH_RE.search(path) or (PII_PATH_RE.search(path) and not path.lower().startswith("/public/")):
                        continue
                    goal = {"url": entry["urls"][0], "objective": line[:300]}
                    add("api-differential", "api-recon", goal, priority=96)
                    added_api += 1
                    if added_api >= 4:
                        break
        return created_ids

    def _negative_request(self, role: str, goal: dict) -> Optional[RequestSpec]:
        url = goal.get("url")
        if not url:
            return None
        parameter = goal.get("parameter", "q")
        if role in {"xss-reviewer", "injection-reviewer"}:
            return RequestSpec("GET", self.methods.with_query(url, parameter, "rek-baseline"))
        if role == "redirect-reviewer":
            return RequestSpec("GET", self.methods.with_query(url, parameter, "https://rek.invalid/"))
        if role == "cors-reviewer":
            return RequestSpec("GET", url, headers={"Origin": "https://rek.invalid"})
        if role == "authorization-worker":
            other = self.profile.identity(goal["other"])
            return RequestSpec("GET", url, headers=other.headers(), context=other.id)
        return None

    def _drain(self) -> None:
        workers = max(1, min(self.config.workers, self.profile.rate.concurrency, 16))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="rek-research") as pool:
            futures = [pool.submit(self._worker_loop, f"worker-{index + 1}") for index in range(workers)]
            for future in futures:
                future.result()

    def _worker_loop(self, worker_id: str) -> None:
        while not self.stop_event.is_set():
            intent = self.queue.claim(self.run_id, worker_id, self.config.lease_seconds)
            if intent is None:
                return
            research_agent_id = f"{worker_id}-{intent.id[:10]}"
            self.graph.update_task(intent.id, "running", agent_id=research_agent_id)
            self.graph.upsert_agent(research_agent_id, self.run_id, intent.role, "running", current_task=intent.id)
            self.graph.start_experiments(intent.id, research_agent_id)
            self.emit("agent_started", {
                "agent_id": research_agent_id, "worker_id": worker_id, "task_id": intent.id,
                "role": intent.role, "skill": intent.skill, "trigger": json.loads(intent.goal),
            })
            heartbeat_stop = threading.Event()

            def heartbeat():
                interval = max(1, self.config.lease_seconds / 3)
                while not heartbeat_stop.wait(interval):
                    try:
                        self.queue.heartbeat(intent.id, worker_id, self.config.lease_seconds)
                    except Exception:
                        return

            beat = threading.Thread(target=heartbeat, daemon=True)
            beat.start()
            try:
                result = self._execute(intent, research_agent_id)
                self.queue.complete(intent.id, worker_id, result)
                self.queue.increment(self.run_id, "completed_intents")
                self.graph.update_task(intent.id, "completed", result=result)
                self.graph.upsert_agent(research_agent_id, self.run_id, intent.role, "completed")
                self._complete_research_experiment(intent, research_agent_id, result)
                self.emit("agent_finished", {
                    "agent_id": research_agent_id, "task_id": intent.id,
                    "role": intent.role, "status": "completed",
                })
            except Exception as exc:
                msg = str(exc)
                if "host health pause" in msg.lower():
                    self.queue.fail(intent.id, worker_id, msg, retry=False)
                    self.graph.update_task(intent.id, "cancelled", error=msg)
                    self.graph.upsert_agent(research_agent_id, self.run_id, intent.role, "cancelled")
                    self.graph.fail_experiments(intent.id, msg, research_agent_id)
                    self.routes.upsert(
                        f"route-{intent.id[-10:]}", msg[:200], "blocked",
                        blocker=msg[:300], reopen_condition="WAF/rate-limit cooldown expiry or operator browser challenge pass",
                    )
                    self.emit("health_pause", {"task_id": intent.id, "reason": msg[:300]})
                    continue
                state = self.queue.fail(intent.id, worker_id, str(exc), retry=True)
                self.graph.update_task(intent.id, state, error=str(exc))
                self.graph.upsert_agent(research_agent_id, self.run_id, intent.role, state)
                self.graph.fail_experiments(intent.id, str(exc), research_agent_id)
                self.emit("agent_finished", {
                    "agent_id": research_agent_id, "task_id": intent.id,
                    "role": intent.role, "status": state, "error": str(exc),
                })
            finally:
                heartbeat_stop.set()
                beat.join(timeout=2)

    def _execute(self, intent: Intent, worker_id: str) -> str:
        goal = json.loads(intent.goal)
        role = intent.role
        if role == "wildcard-mapper":
            return self._execute_wildcard(goal["domain"], worker_id, intent.id)
        if role in self.MODEL_ROLE_SKILLS:
            if role == "exploit-agent":
                from .exploiter import run_exploit_agent

                est_tokens = min(max(int(goal.get("tokens", 1_200_000)), 10_000), 2_000_000)
                with self._lock:
                    if self._total_model_tokens + est_tokens > self.config.max_total_tokens:
                        raise ValueError("whole-run model token budget exhausted")
                    self._total_model_tokens += est_tokens
                actual_tokens = 0
                try:
                    res_text = run_exploit_agent(self, intent, goal, worker_id)
                    try:
                        actual_tokens = int((json.loads(res_text) or {}).get("tokens") or 0)
                    except Exception:
                        actual_tokens = 0
                    return res_text
                finally:
                    with self._lock:
                        self._total_model_tokens += actual_tokens - est_tokens
            return self._execute_model_research(intent, worker_id)
        if role == "exploit-mission":
            from .exploiter import run_exploit_mission

            return run_exploit_mission(self, goal, worker_id, intent.id)
        if role == "exploit-script":
            from .exploiter import run_script_mission

            return run_script_mission(self, goal, worker_id, intent.id)
        if role == "surface-mapper":
            result = self.recon.crawl(
                goal["url"], max_pages=self.config.max_pages,
                max_depth=self.config.max_depth, agent_id=worker_id, task_id=intent.id,
            )
            targets = self._targets_from_recon(result)
            with self._lock:
                self.recon_targets.extend(targets)
            return json.dumps({
                "pages": len(result.pages), "scripts": len(result.scripts),
                "endpoints": len(result.endpoints), "candidates": result.candidates,
                "targets": targets,
            })
        if role == "xss-reviewer":
            outcome = self.methods.reflected_xss(
                goal["url"], goal.get("parameter", "q"), goal.get("asset_id"), worker_id, intent.id,
            )
            return self._outcome(outcome)
        if role == "injection-reviewer":
            outcome = self.methods.sql_error(
                goal["url"], goal.get("parameter", "q"), goal.get("asset_id"), worker_id, intent.id,
            )
            return self._outcome(outcome)
        if role == "redirect-reviewer":
            destination = goal.get("destination") or "https://rek.invalid/"
            allowed_dests = {"https://rek.invalid/", "https://example.com/", "https://example.org/", "http://example.com/"}
            if destination not in allowed_dests:
                destination = "https://rek.invalid/"
            outcome = self.methods.open_redirect(
                goal["url"], goal.get("parameter", "next"), destination=destination,
                asset_id=goal.get("asset_id"), agent_id=worker_id, task_id=intent.id,
            )
            return self._outcome(outcome)
        if role == "cors-reviewer":
            outcome = self.methods.cors(
                goal["url"], asset_id=goal.get("asset_id"), agent_id=worker_id, task_id=intent.id,
            )
            return self._outcome(outcome)
        if role == "js-analyst":
            if not self.researcher:
                from .researcher import ResearcherToolkit
                self.researcher = ResearcherToolkit(self.graph, self.http, self.methods)
            summary = self.researcher.analyze_app(goal["url"], worker_id, intent.id)
            return json.dumps(summary, ensure_ascii=False)
        if role == "api-differential":
            if not self.researcher:
                from .researcher import ResearcherToolkit
                self.researcher = ResearcherToolkit(self.graph, self.http, self.methods)
            outcome = self.researcher.api_differential(
                goal["url"], goal.get("parameter"), worker_id, intent.id,
                extra_requests=goal.get("extra_requests"),
            )
            return self._outcome(outcome)
        if role == "misconfiguration-analyst":
            outcomes = self.methods.security_headers(
                goal["url"], goal.get("asset_id"), worker_id, intent.id,
            )
            return json.dumps({"observations": len(outcomes)})
        if role == "authorization-worker":
            outcome = self.methods.idor(
                goal["url"], self.profile.identity(goal["owner"]),
                self.profile.identity(goal["other"]), goal.get("private_markers"),
                goal.get("asset_id"), worker_id, intent.id,
            )
            return self._outcome(outcome)
        if role == "evidence-reviewer":
            return self._review_evidence(worker_id, intent.id)
        if role == "reporter":
            self._report = self.build_report("reporting")
            report = self.save_report()
            markdown = self.save_markdown()
            return json.dumps({"json": str(report), "markdown": str(markdown)})
        if role == "tool-executor":
            return self._execute_tool(goal, worker_id, intent.id)
        raise ValueError(f"unsupported intent role: {role}")

    @staticmethod
    def _tool_payload(result: dict) -> dict:
        content = result.get("content", "")
        if result.get("is_error"):
            raise ValueError(content[:500])
        try:
            return json.loads(content[content.index("{"):content.rindex("}") + 1])
        except (ValueError, json.JSONDecodeError) as exc:
            raise ValueError(f"tool returned an unreadable result: {content[:200]}") from exc

    def _execute_wildcard(self, domain: str, worker_id: str, task_id: str) -> str:
        from .tools import RunContext, build_default_registry

        registry = build_default_registry()
        ctx = RunContext(
            graph=self.graph, scope=self.scope, approval=ApprovalGate(mode="turbo"),
            budget=Budget(max_tool_calls=1200), workdir=str(self.run_dir / "workspace"),
            on_event=self.emit, governor=self.governor, agent_id=worker_id,
            task_id=task_id, research_http=self.http, web_methods=self.methods,
            allow_experiments=self.profile.allows_active, method_allowed=self.profile.allows_method,
            oob=self.oob, mcp=self.mcp, identities=self.profile.identities,
        )
        from .fast_recon import discover_subdomains

        fast = discover_subdomains(domain, self.scope)
        candidates = set(fast.get("candidates", []))
        sources = list(fast.get("sources", []))
        discovery_errors = list(fast.get("errors", []))
        try:
            discovered = self._tool_payload(registry.dispatch("ct_subdomains", {"domain": domain}, ctx))
            ct_candidates = discovered.get("candidates", [])
            candidates.update(ct_candidates)
            sources.append({"tool": "crt.sh", "candidates": len(ct_candidates)})
        except Exception as exc:
            discovery_errors.append(f"crt.sh: {exc}")
            if not candidates:
                raise
        candidates = sorted(candidates)
        fast_for_evidence = {**fast, "candidates": candidates, "errors": discovery_errors}
        discovery_evidence = self.graph.record_exchange(
            "fast_recon", domain, {"domain": domain, "sources": sources}, fast_for_evidence,
            agent_id=worker_id, task_id=task_id,
        )
        self.emit("fast_recon", {
            "domain": domain, "sources": sources, "errors": discovery_errors,
            "candidates": len(candidates), "evidence_id": discovery_evidence,
        })

        def priority(host: str) -> int:
            weights = {
                "storefront": 15, "console": 14, "admin": 13, "api": 12,
                "buy": 11, "service": 10, "secure": 9, "login": 8,
                "partner": 7, "loyalty": 6, "choices": 5, "www": 2,
                "staging": 1, "internal": -30, "rds": -40, "opensearch": -40,
            }
            return sum(value for key, value in weights.items() if key in host)

        live = []
        blocked = 0
        unresolved = 0
        errors = 0
        ordered = sorted(candidates, key=priority, reverse=True)
        probe_limit = max(self.config.max_hosts * 4, 40)
        ordered = ordered[:probe_limit]

        def validate(host: str) -> tuple[str, dict, str]:
            self.graph.add_asset("subdomain", host, {"source": "wildcard-discovery"})
            if self.stop_event.is_set():
                return host, {}, "stopped"
            try:
                dns = self._tool_payload(registry.dispatch("dns_lookup", {"host": host}, ctx))
                if not dns.get("addresses"):
                    return host, {}, "unresolved"
                probe = self._tool_payload(registry.dispatch("http_probe", {"url": f"https://{host}/"}, ctx))
                return host, probe, "probed"
            except Exception as exc:
                self.graph.add_fact(
                    f"Wildcard validation failed for {host}: {exc}", source="wildcard-mapper",
                    agent_id=worker_id, task_id=task_id,
                )
                return host, {}, "error"

        probe_workers = max(1, min(self.profile.rate.concurrency, 8))
        with ThreadPoolExecutor(max_workers=probe_workers, thread_name_prefix="rek-wildcard") as pool:
            probed = list(pool.map(validate, ordered))
        for host, probe, outcome in probed:
            if outcome == "unresolved":
                unresolved += 1
                continue
            if outcome in {"error", "stopped"}:
                errors += 1
                continue
            status = probe.get("status", 0)
            if status in {400, 403, 404, 408, 421, 429, 500, 502, 503, 504, 521}:
                blocked += 1
                continue
            live.append(host)
            self.graph.add_asset("app", f"https://{host}", {"source": "wildcard-validation"})
            if len(live) <= self.config.max_hosts:
                self._queue_intent(
                    "surface-mapper", "attack-surface-mapping",
                    {"url": f"https://{host}"}, priority=105,
                )
        return json.dumps({
            "domain": domain, "ct_candidates": len(candidates), "unresolved": unresolved,
            "blocked_or_inactive": blocked, "validation_errors": errors, "live_applications": live,
            "queued_applications": min(len(live), self.config.max_hosts), "sources": sources,
        })

    def _execute_model_research(self, intent: Intent, worker_id: str) -> str:
        from .agent import AdaptiveAgent
        from .model_runtime import resolve_working_llm_client
        from .skills import select_skills

        goal = json.loads(intent.goal)
        objective = goal.get("objective") or goal.get("url")
        if not objective:
            raise ValueError("model research requires an objective or observed URL")
        skills = select_skills([self.MODEL_ROLE_SKILLS[intent.role]])
        if not skills:
            raise ValueError(f"required skill is not installed: {self.MODEL_ROLE_SKILLS[intent.role]}")
        with self._lock:
            if self._total_model_tokens + self.config.task_tokens > self.config.max_total_tokens:
                raise ValueError("whole-run model token budget exhausted")
            self._total_model_tokens += self.config.task_tokens
        actual_tokens = 0
        client = resolve_working_llm_client(on_event=self.emit)
        profile = client.config.resolve_chain()[0]
        try:
            agent = AdaptiveAgent(
                graph=self.graph, client=client, scope=self.scope,
                approval=ApprovalGate(mode="turbo"),
                budget=Budget(
                    max_turns=self.config.task_turns, max_tool_calls=self.config.task_tools,
                    max_tokens=self.config.task_tokens,
                ),
                skills=skills, workdir=str(self.run_dir / "workspace"), on_event=self.emit,
                governor=self.governor, agent_id=worker_id, task_id=intent.id,
                role=intent.role, research_http=self.http, web_methods=self.methods,
                asset_id=intent.asset_id, allow_experiments=self.profile.allows_active,
                method_allowed=self.profile.allows_method, execution_gateway=self.offline,
                research_context=self.context,
                oob=self.oob, mcp=self.mcp, identities=self.profile.identities,
            )
            result = agent.run(self._research_brief(intent, goal))
            actual_tokens = result.input_tokens + result.output_tokens
            if result.stopped_reason.startswith("llm_unavailable"):
                raise RuntimeError(result.stopped_reason)
            prefix = "Independent challenge result" if intent.role == "evidence-challenger" else "Research conclusion"
            self.graph.add_fact(
                f"{prefix}: {result.final_text}",
                source=intent.role, asset_id=intent.asset_id,
                agent_id=worker_id, task_id=intent.id,
            )
            self.graph.upsert_agent(
                worker_id, self.run_id, intent.role, "completed",
                model=profile.model, turns=result.turns,
                input_tokens=result.input_tokens, output_tokens=result.output_tokens,
            )
            self.emit("research_result", {
                "role": intent.role, "task_id": intent.id, "summary": result.final_text,
                "turns": result.turns, "tokens": actual_tokens, "findings": len(result.findings),
                "stopped_reason": result.stopped_reason,
            })
            return json.dumps({
                "summary": result.final_text, "turns": result.turns, "tokens": actual_tokens,
                "findings": len(result.findings), "stopped_reason": result.stopped_reason,
            })
        finally:
            with self._lock:
                self._total_model_tokens += actual_tokens - self.config.task_tokens

    def _service_context(self, url: Optional[str]) -> dict:
        if not url:
            return {}
        service_origin = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
        service = next(
            (item for item in self._service_map_data()["services"] if item["origin"] == service_origin),
            None,
        )
        if not service:
            return {}
        return {
            "origin": service["origin"], "route_count": service["route_count"],
            "technologies": service.get("technologies", []),
            "related_routes": service["endpoints"][:8],
        }

    def _research_brief(self, intent: Intent, goal: dict) -> str:
        asset = None
        if intent.asset_id is not None:
            asset = next((item for item in self.graph.list_assets() if item["id"] == intent.asset_id), None)
        related_facts = [
            item for item in self.graph.list_facts()
            if intent.asset_id is not None and item.get("asset_id") == intent.asset_id
        ][-10:]
        related_tasks = [
            {
                "role": item["role"], "status": item["status"],
                "result": item.get("result", "")[:1200], "error": item.get("error", "")[:400],
            }
            for item in self.graph.list_tasks()
            if intent.asset_id is not None and item.get("asset_id") == intent.asset_id and item["id"] != intent.id
        ][-6:]
        finding = None
        if goal.get("finding_id"):
            try:
                row = self.graph.get_finding(int(goal["finding_id"]))
            except (TypeError, ValueError):
                row = None
            if row:
                finding = {
                    key: row.get(key) for key in (
                        "id", "title", "severity", "status", "root_cause", "evidence_id", "asset_id",
                    )
                }
        context = {
            "objective": goal.get("objective") or goal.get("url"),
            "observed_url": goal.get("url"),
            "hypothesis": goal.get("hypothesis"),
            "experiment": goal.get("experiment"),
            "asset": asset,
            "service_context": self._service_context(goal.get("url")),
            "candidate": finding,
            "relevant_shared_facts": related_facts,
            "prior_asset_results": related_tasks,
            "engagement": {
                "execution": self.profile.execution.value,
                "allowed_methods": sorted(self.profile.allowed_methods),
                "prohibited_methods": sorted(self.profile.prohibited_methods),
                "controlled_identity_ids": [item.id for item in self.profile.identities],
                "operator_notes": self.profile.notes[:4000],
            },
        }
        rendered = json.dumps(context, ensure_ascii=False, default=str)
        if len(rendered) > 20_000:
            context["relevant_shared_facts"] = related_facts[-4:]
            context["prior_asset_results"] = related_tasks[-3:]
            context["engagement"]["operator_notes"] = self.profile.notes[:1000]
            rendered = json.dumps(context, ensure_ascii=False, default=str)
        prompt = (
            "Complete this narrow research assignment with a fresh context. Use captured evidence, "
            "record negative results and limitations, and stop when the objective is answered.\n" + rendered[:24_000]
        )
        from .playbook import load_operator_playbook
        pb = load_operator_playbook(6500, run_dir=getattr(self, "run_dir", None))
        if pb:
            prompt += "\n\n=== OPERATOR FIELDCRAFT & THOUGHT-PROCESS PLAYBOOK ===\n" + pb
        return prompt

    def _plan_research_challenges(self) -> int:
        with self._lock:
            if self._total_model_tokens + self.config.task_tokens > self.config.max_total_tokens:
                self.emit("model_budget_exhausted", {"total_model_tokens": self._total_model_tokens})
                return 0
        challenged = 0
        for finding in self.graph.list_findings():
            if finding["status"] != "candidate" or finding["id"] in self._challenged_findings:
                continue
            finding_id = finding["id"]
            intent_id = self._queue_intent(
                "evidence-challenger", "finding-evidence",
                {
                    "finding_id": finding_id,
                    "evidence_id": finding.get("evidence_id"),
                    "competition_group": f"finding-{finding_id}",
                    "hypothesis": f"The candidate '{finding['title']}' has a benign alternate explanation.",
                    "objective": (
                        f"Independently challenge candidate finding ID {finding_id}. Inspect its exact captured "
                        "request and response, compare it with any baseline or competing evidence, and try to "
                        "disprove the claim. Record a concise evidence-based conclusion as a fact. Do not change "
                        "finding status and do not invent impact."
                    ),
                },
                priority=100, asset_id=finding.get("asset_id"),
            )
            if intent_id:
                challenged += 1
                self._challenged_findings.add(finding_id)
                self.emit("competition", {
                    "finding_id": finding_id, "task_id": intent_id,
                    "reason": "An independent challenger was scheduled to disprove this candidate.",
                })
        return challenged

    def _complete_research_experiment(self, intent: Intent, agent_id: str, result: str) -> None:
        try:
            payload = json.loads(result)
        except (TypeError, ValueError):
            payload = {"summary": result}
        task_findings = [
            finding for finding in self.graph.list_findings() if finding.get("task_id") == intent.id
        ]
        verdict = str(payload.get("verdict") or "")
        if verdict not in {"negative", "observation", "candidate", "reproduced", "inconclusive"}:
            verdict = "candidate" if task_findings else "inconclusive"
        evidence_id = payload.get("evidence_id")
        if evidence_id is None and task_findings:
            evidence_id = task_findings[0].get("evidence_id")
        rationale = str(
            payload.get("rationale") or payload.get("summary") or
            (f"{len(task_findings)} evidence-linked candidate(s) recorded." if task_findings else "Task completed without a candidate.")
        )
        next_step = str(payload.get("required_next_validation") or payload.get("next_step") or "")
        self.graph.complete_experiment(
            intent.id, verdict, rationale, test_evidence_id=evidence_id,
            baseline_evidence_id=payload.get("baseline_evidence_id"),
            control_evidence_id=payload.get("control_evidence_id"),
            next_step=next_step, agent_id=agent_id,
        )
        if intent.role in self.MODEL_ROLE_SKILLS:
            self.graph.update_task(
                intent.id, "completed", turns=int(payload.get("turns", 0)),
                tokens=int(payload.get("tokens", 0)),
            )

    def _debrief_competitions(self) -> int:
        with self._lock:
            if self._total_model_tokens + self.config.task_tokens > self.config.max_total_tokens:
                return 0
        hypotheses = self.graph.list_hypotheses()
        experiments = self.graph.list_experiments()
        groups = {}
        for hypothesis in hypotheses:
            group = hypothesis.get("competition_group") or ""
            if group:
                groups.setdefault(group, []).append(hypothesis)
        queued = 0
        for group, lanes in groups.items():
            if len(lanes) < 2:
                continue
            hypothesis_ids = {item["id"] for item in lanes}
            related = [item for item in experiments if item.get("hypothesis_id") in hypothesis_ids]
            if not related or any(item["status"] in {"planned", "running"} for item in related):
                continue
            signature = json.dumps([
                (item["id"], item["status"], item["verdict"], item["test_evidence_id"])
                for item in related
            ], sort_keys=True)
            if (group, signature) in self._competition_debriefs:
                continue
            self._competition_debriefs.add((group, signature))
            positive = [item for item in related if item["verdict"] in {"candidate", "reproduced"}]
            negative = [item for item in related if item["verdict"] == "negative"]
            contested = bool(positive and negative)
            decision = (
                "conflicting evidence requires an independent adjudication"
                if contested else
                "positive lanes remain candidates for validation" if positive else
                "all completed lanes were non-positive; do not repeat them without new evidence"
            )
            summary = {
                "competition_group": group, "decision": decision,
                "positive_experiments": [item["id"] for item in positive],
                "negative_experiments": [item["id"] for item in negative],
            }
            self.graph.add_fact(
                "Coordinator debrief: " + json.dumps(summary), source="coordinator",
                asset_id=next((item.get("asset_id") for item in lanes if item.get("asset_id")), None),
            )
            self.emit("coordinator_debrief", summary)
            if not contested:
                continue
            evidence = [{
                "experiment_id": item["id"], "verdict": item["verdict"],
                "rationale": item["rationale"][:800],
                "baseline_evidence_id": item.get("baseline_evidence_id"),
                "test_evidence_id": item.get("test_evidence_id"),
                "control_evidence_id": item.get("control_evidence_id"),
            } for item in related]
            intent_id = self._queue_intent(
                "evidence-challenger", "finding-evidence", {
                    "objective": (
                        f"Adjudicate competition group {group}. Compare the contradictory experiments below, "
                        "inspect their exact captured evidence with http_evidence or get_exchange, identify "
                        "controls and alternate explanations, and record an evidence-based fact. Do not change "
                        "finding status and do not invent impact.\n" + json.dumps(evidence)
                    ),
                    "competition_group": group,
                    "hypothesis": f"The positive result in competition group {group} survives independent comparison.",
                    "rationale": "Positive and negative independent experiments conflict.",
                }, priority=105,
                asset_id=next((item.get("asset_id") for item in lanes if item.get("asset_id")), None),
            )
            if intent_id:
                queued += 1
        return queued

    @staticmethod
    def _outcome(outcome) -> str:
        return json.dumps({
            "verdict": outcome.assessment.verdict.value,
            "rationale": outcome.assessment.rationale,
            "required_next_validation": outcome.assessment.required_next_validation,
            "finding_id": outcome.finding_id, "duplicate_of": outcome.duplicate_of,
            "evidence_id": outcome.assessment.evidence_id,
            "baseline_evidence_id": outcome.baseline_evidence_id,
            "control_evidence_id": outcome.control_evidence_id,
        })

    def _execute_tool(self, goal: dict, worker_id: str, task_id: str) -> str:
        if goal.get("shell"):
            if not self.profile.allows_shell:
                raise ValueError("shell commands require an exploit-validation or comprehensive profile")
            request = ExecutionRequest.from_shell(
                goal["shell"], backend="host", timeout_seconds=goal.get("timeout", 120),
                tool_name=goal.get("tool_name", "shell"), metadata={"task_id": task_id},
            )
            policy = ExecutionPolicy.comprehensive()
        else:
            request = ExecutionRequest.from_argv(
                goal["argv"], backend="host", timeout_seconds=goal.get("timeout", 120),
                tool_name=goal.get("tool_name"), metadata={"task_id": task_id},
            )
            policy = ExecutionPolicy.standard()
        result = self.execution.run(request, policy=policy)
        artifacts = {}
        for name in ("stdout", "stderr"):
            content = getattr(result, name)
            if content:
                artifacts[name] = self.store.put(
                    content, f"command-{name}", {"task_id": task_id},
                ).id
        self.graph.log_event("tool_execution", {
            "execution_id": result.execution_id, "status": result.status,
            "exit_code": result.exit_code, "tool": result.tool_name,
            "artifacts": artifacts, "worker": worker_id,
        }, agent_id=worker_id, task_id=task_id)
        return json.dumps(result.to_dict())

    def _browser_factory(self):
        if not self.profile.allows_browser:
            return None
        try:
            from .browser import BrowserSession
            import playwright  # noqa: F401

            return lambda: BrowserSession(
                self.graph, self.scope, self.store, headless=True,
                channel="chrome", on_event=self.emit,
            )
        except ImportError:
            return None

    def _spawn_variant_missions(self) -> int:
        """XBOW-style variant analysis: on a validated exploit, test sibling parameters on the same route."""
        if not self.profile.allows_active:
            return 0
        class_map = {
            "executed-browser-xss": "xss", "reflected-output-without-context-encoding": "xss",
            "template-expression-execution": "ssti", "command-arithmetic-evaluation": "cmdi",
            "boolean-sqli-differential": "sqli",
        }
        index = self._observed_url_index()
        queued = 0
        skip_params = {"sid", "authenticationcode", "token", "password", "account", "accountnumber", "csrf_token", "csrf"}
        for finding in self.graph.list_findings():
            if finding.get("status") not in {"needs_review", "reproduced"}:
                continue
            root = finding.get("root_cause") or ""
            vclass = class_map.get(root)
            if not vclass:
                continue
            try:
                detail = json.loads(finding.get("detail") or "{}")
            except (TypeError, ValueError):
                detail = {}
            base_url = detail.get("base_url")
            param = detail.get("parameter")
            if not base_url:
                eid = finding.get("evidence_id")
                if eid:
                    try:
                        req = self.http.recorder.replay_request(eid)
                        u = urlsplit(req.get("url") or "")
                        base_url = urlunsplit((u.scheme, u.netloc, u.path, "", ""))
                        if not param:
                            qs = parse_qsl(u.query, keep_blank_values=True)
                            param = qs[0][0] if qs else None
                    except Exception:
                        pass
            if not base_url:
                continue
            parts = urlsplit(base_url)
            host = (parts.hostname or "").lower()
            path = self._normalize_observed_path(parts.path)
            key = (root, host, path)
            if key in self._variant_spawned:
                continue
            self._variant_spawned.add(key)
            entry = index.get((host, path)) or {}
            params = [
                p for p in sorted(entry.get("params", {}).keys())
                if p != param and p.lower() not in skip_params and not p.startswith("__cf")
            ][:3]
            for sibling in params:
                vgoal = {
                    "url": base_url, "parameter": sibling, "vuln_class": vclass,
                    "operator": True, "context": f"variant-of-{finding['id']}",
                    "objective": f"Variant analysis of proven {root} from parameter '{param}' onto sibling parameter '{sibling}'",
                    "hypothesis": f"Sibling parameter '{sibling}' shares the vulnerable processing path of proven parameter '{param}' on {path}",
                }
                iid = self._queue_intent("exploit-mission", "exploit-construction", vgoal, priority=112)
                if iid:
                    queued += 1
            if queued >= 6:
                break
        if queued:
            self.emit("variant_analysis", {"queued": queued})
        return queued

    def _review_evidence(self, worker_id: str, task_id: str) -> str:
        from .validation import CandidateValidator, ValidationResult

        reviewed = {
            "confirmed_quotes": 0, "rejected_quotes": 0, "unlinked": 0,
            "reproduced": 0, "inconclusive": 0, "validator_unavailable": 0,
        }
        browser_factory = self._browser_factory()
        validator = CandidateValidator(self.http, browser_factory=browser_factory)
        experiments = self.graph.list_experiments()
        for finding in self.graph.list_findings():
            if finding["status"] not in {"candidate", "duplicate"}:
                continue
            evidence_id = finding.get("evidence_id")
            if not evidence_id:
                reviewed["unlinked"] += 1
                continue
            try:
                captured = self.http.recorder.full_response(evidence_id)
                header_text = "\n".join(
                    f"{key}: {value}" for key, value in captured.get("headers", {}).items()
                )
                haystack = (header_text.encode("utf-8") + b"\n" + captured.get("body", b"")).lower()
                matches = all(
                    part.encode("utf-8").lower() in haystack
                    for part in finding["evidence"].split("; ") if part
                )
            except Exception:
                matches = False
            if not matches:
                reviewed["rejected_quotes"] += 1
                self.graph.update_finding_status(
                    finding["id"], "rejected", "evidence quote not present in captured response",
                    reviewer="rek-evidence-validator",
                )
                self.emit("evidence_review", {
                    "finding_id": finding["id"], "matches": False, "evidence_id": evidence_id,
                })
                continue

            reviewed["confirmed_quotes"] += 1
            if finding["status"] == "duplicate":
                self.graph.update_finding_status(
                    finding["id"], "duplicate",
                    f"duplicate evidence quote confirmed; validate canonical finding {finding.get('duplicate_of')}",
                    reviewer="rek-evidence-validator",
                )
                self.emit("evidence_review", {
                    "finding_id": finding["id"], "matches": True, "evidence_id": evidence_id,
                    "validation": "canonical_only",
                })
                continue
            validation = None
            if self.profile.allows_active:
                name = f"independent-validation-finding-{finding['id']}"
                source_experiment = next(
                    (item for item in experiments if item["task_id"] == finding.get("task_id")), None,
                )
                self.graph.add_experiment(
                    name=name, kind=finding.get("root_cause") or "evidence-review",
                    hypothesis_id=source_experiment.get("hypothesis_id") if source_experiment else None,
                    task_id=task_id, agent_id=worker_id,
                )
                try:
                    validation = validator.validate(finding)
                    self.graph.complete_experiment(
                        task_id, validation.verdict, validation.rationale, name=name,
                        baseline_evidence_id=validation.baseline_evidence_id,
                        test_evidence_id=validation.test_evidence_id,
                        control_evidence_id=validation.control_evidence_id,
                        next_step=validation.next_step, agent_id=worker_id,
                    )
                    reviewed["reproduced" if validation.verdict == "reproduced" else "inconclusive"] += 1
                    self.graph.add_fact(
                        f"Independent validation for finding {finding['id']}: {validation.rationale}",
                        source="deterministic-validator", asset_id=finding.get("asset_id"),
                        agent_id=worker_id, task_id=task_id,
                    )
                    self.graph.annotate_finding(finding["id"], {
                        "independent_validation": {
                            "verdict": validation.verdict, "rationale": validation.rationale,
                            "baseline_evidence_id": validation.baseline_evidence_id,
                            "test_evidence_id": validation.test_evidence_id,
                            "control_evidence_id": validation.control_evidence_id,
                            "checks": validation.checks,
                        },
                        "required_next_validation": validation.next_step,
                    })
                except Exception as exc:
                    validation = ValidationResult("failed", f"Validator error: {exc}")
                    reviewed["validator_unavailable"] += 1
                    self.graph.complete_experiment(
                        task_id, "failed", f"Validator error: {exc}", name=name, agent_id=worker_id,
                    )
                self.emit("validation", {
                    "finding_id": finding["id"], "verdict": validation.verdict,
                    "rationale": validation.rationale, "next_step": validation.next_step,
                    "baseline_evidence_id": validation.baseline_evidence_id,
                    "test_evidence_id": validation.test_evidence_id,
                    "control_evidence_id": validation.control_evidence_id,
                })
            note = "verbatim evidence confirmed; "
            if validation and validation.verdict == "reproduced":
                note += "independent baseline/control reproduction succeeded; operator impact review required"
            elif validation:
                note += validation.rationale
            else:
                note += "active reproduction unavailable in this execution profile; reproduce impact"
            self.graph.update_finding_status(
                finding["id"], "needs_review", note, reviewer="rek-evidence-validator",
            )
            self.emit("evidence_review", {
                "finding_id": finding["id"], "matches": True, "evidence_id": evidence_id,
                "validation": validation.verdict if validation else "not_run",
            })
        variants_queued = self._spawn_variant_missions()
        return json.dumps({**reviewed, "variants_queued": variants_queued, "clusters": self.dedup.clusters()})

    def _targets_from_recon(self, result: ReconResult) -> list[dict]:
        targets = []
        endpoint_ids = {asset["value"]: asset["id"] for asset in self.graph.list_assets("endpoint")}

        def add(role, skill, url, parameter=None, priority=50, **extra):
            if not url:
                return
            try:
                if self.scope.check_targets([url]):
                    self.graph.log_event("scope_target_skipped", {"role": role, "url": url})
                    return
            except ValueError:
                return
            extra.setdefault("asset_id", endpoint_ids.get(url))
            goal = {"url": url, **extra}
            if parameter:
                goal["parameter"] = parameter
            targets.append({"role": role, "skill": skill, "goal": goal, "priority": priority})

        for page in result.pages:
            for form in page.forms:
                for parameter in form.get("parameters", []):
                    add(
                        "xss-reviewer", "client-side-security", form["action"], parameter, 90,
                        asset_id=form.get("asset_id", page.asset_id),
                    )
                    add(
                        "injection-reviewer", "injection-review", form["action"], parameter, 90,
                        asset_id=form.get("asset_id", page.asset_id),
                    )
            for link in page.links:
                parameters = {
                    key for key, _ in parse_qsl(urlsplit(link).query, keep_blank_values=True)
                    if not key.startswith("__cf_chl_")
                }
                for parameter in parameters:
                    add("xss-reviewer", "client-side-security", link, parameter, 75)
                    add("injection-reviewer", "injection-review", link, parameter, 75)
                redirect_params = {"next", "url", "redirect", "return", "returnurl", "continue", "destination", "target"}
                for parameter in parameters & redirect_params:
                    add("redirect-reviewer", "client-side-security", link, parameter, 80)
            add("cors-reviewer", "api-recon", page.url, priority=35)
        add(
            "misconfiguration-analyst", "security-misconfiguration", self.base_url,
            priority=20, asset_id=result.pages[0].asset_id if result.pages else None,
        )
        for endpoint in result.endpoints:
            match = re.search(r"/(\d+)(?:/|$)", urlsplit(endpoint).path)
            if not match:
                continue
            object_id = match.group(1)
            owner = next((identity for identity in self.profile.identities if object_id in identity.objects), None)
            other = next((identity for identity in self.profile.identities if owner and identity.id != owner.id), None)
            if owner and other:
                add(
                    "authorization-worker", "access-control-review", endpoint,
                    priority=95, owner=owner.id, other=other.id,
                )
        if len(self.profile.identities) > 1 and not any(
            target["role"] == "authorization-worker" for target in targets
        ):
            self.graph.add_fact(
                "Authorization coverage requires identity-to-owned-object mappings for discovered object IDs.",
                source="coverage-critic",
            )
        return targets[: self.config.max_intents]

    def _plan_from_recon(self) -> None:
        if not self.recon_targets:
            recovered = []
            for intent in self.queue.list_intents(self.run_id):
                if intent.role != "surface-mapper" or not intent.result:
                    continue
                try:
                    result = json.loads(intent.result)
                    recovered.extend(result.get("targets", []))
                except (TypeError, ValueError):
                    continue
            self.recon_targets = recovered

        def research_value(target: dict) -> float:
            goal = target["goal"]
            text = str(goal.get("url", "")).lower()
            value = float(target["priority"])
            for needle, weight in (
                ("transaction", 35), ("order", 30), ("membership", 28), ("profile", 26),
                ("auth", 22), ("redirect", 22), ("return", 18), ("service", 16),
                ("api", 14), ("user", 12), ("account", 12), ("config", 8),
                ("__cf_chl", -100), ("recaptcha", -60), ("banner", -12),
            ):
                if needle in text:
                    value += weight
            return value

        quotas = {
            "xss-reviewer": 0.24, "injection-reviewer": 0.24,
            "redirect-reviewer": 0.16, "cors-reviewer": 0.10,
            "misconfiguration-analyst": 0.05, "authorization-worker": 0.10,
        }
        role_counts = {role: 0 for role in quotas}
        role_limits = {
            role: max(2, int(self.config.max_intents * fraction)) for role, fraction in quotas.items()
        }
        ordered = sorted(self.recon_targets, key=research_value, reverse=True)
        for target in ordered:
            role = target["role"]
            if role in self.METHOD_ROLES and not self.profile.allows_active:
                self.graph.add_fact(
                    f"Skipped {role}: active experiments are disabled by the execution profile.",
                    source="policy",
                )
                continue
            if role in quotas and role_counts[role] >= role_limits[role]:
                continue
            goal = target["goal"]
            goal["research_value"] = research_value(target)
            intent_id = self._queue_intent(
                role, target["skill"], goal,
                priority=research_value(target), asset_id=goal.get("asset_id"),
            )
            if intent_id and role in quotas:
                role_counts[role] += 1
        self.emit("research_budget", {
            "allocated": role_counts, "limits": role_limits,
            "candidate_targets": len(self.recon_targets),
        })

    def _service_map_data(self) -> dict:
        asset_count = self.graph.summary()["assets"]
        if not self._service_map or self._service_map_assets != asset_count:
            from .research_map import ServiceMapper
            self._service_map = ServiceMapper(self.graph).build()
            self._service_map_assets = asset_count
        return self._service_map

    def _prepare_adaptive_research(self) -> None:
        context_result = self.context.ingest()
        self.emit("context_ingested", context_result)
        service_map = self._service_map_data()
        existing = {
            (item["statement"], item.get("asset_id")) for item in self.graph.list_hypotheses()
        }
        for question in service_map["hypotheses"][:30]:
            key = (question["statement"], question["asset_id"])
            if key in existing:
                continue
            existing.add(key)
            self.graph.add_hypothesis(
                question["statement"],
                rationale=f"Derived from observed {question['kind']} route semantics; not a vulnerability claim.",
                asset_id=question["asset_id"], source="service-analysis",
            )
            self.emit("research_question", question)
        self.emit("service_map", {
            "services": len(service_map["services"]),
            "research_questions": len(service_map["hypotheses"]),
            "generated_urls_excluded": True,
            "state_changing_routes_excluded": True,
        })

    def _adaptive_plan(self) -> int:
        before = len(self._planned_keys)
        with self._lock:
            if self._total_model_tokens >= self.config.max_total_tokens:
                self.emit("model_budget_exhausted", {"total_model_tokens": self._total_model_tokens})
                return 0
        try:
            client = getattr(self.planner, "client", None)
            token_before = int(getattr(client, "total_input_tokens", 0)) + int(getattr(client, "total_output_tokens", 0))
            proposals = self.planner.propose(self)
            token_after = int(getattr(client, "total_input_tokens", 0)) + int(getattr(client, "total_output_tokens", 0))
            with self._lock:
                self._total_model_tokens += max(0, token_after - token_before)
                if self._total_model_tokens > self.config.max_total_tokens:
                    raise ValueError("whole-run model token budget exhausted by the coordinator")
        except Exception as exc:
            self.graph.log_event("planner_unavailable", {"error": str(exc)})
            self.emit("planner_unavailable", {"reason": str(exc)})
            return 0
        for proposal in proposals[:10]:
            try:
                role = proposal["role"]
                if role not in self.PLANNER_ROLES:
                    raise ValueError(f"planner proposed unsupported role: {role}")
                goal = proposal["goal"]
                if not isinstance(goal, dict):
                    raise ValueError("planner goal must be an object")
                self._validate_planner_goal(role, goal)
                skill = proposal.get("skill", role)
                from .skills import select_skills
                if not select_skills([skill]):
                    raise ValueError(f"planner selected an unavailable methodology: {skill}")
                if role in self.MODEL_ROLE_SKILLS and skill != self.MODEL_ROLE_SKILLS[role]:
                    raise ValueError(f"{role} must use {self.MODEL_ROLE_SKILLS[role]} methodology")
                if role in self.METHOD_ROLE_SKILLS and skill != self.METHOD_ROLE_SKILLS[role]:
                    raise ValueError(f"{role} must use {self.METHOD_ROLE_SKILLS[role]} methodology")
                rationale = str(proposal.get("rationale", ""))[:1000]
                if len(rationale.strip()) < 20 or not re.search(
                    r"(?:observ|recon|crawl|script|javascript|source|bundle|endpoint|route|parameter|"
                    r"config|header|cors|redirect|flow|finding|candidate|service|api|response|request|"
                    r"session|sso|token|tenant|client|evidence|experiment|hypothes|code|html|\bjs\b)",
                    rationale, re.I,
                ):
                    raise ValueError("planner rationale must cite concrete observed evidence")
                prior = len(self._planned_keys)
                intent_id = self._queue_intent(
                    role, skill, goal, priority=max(-100, min(100, float(proposal.get("priority", 10)))),
                    asset_id=goal.get("asset_id") or self._asset_for_goal(goal),
                )
                if len(self._planned_keys) == prior:
                    continue
                self.emit("research_plan", {
                    "task_id": intent_id, "role": role, "skill": skill, "goal": goal,
                    "rationale": rationale, "competition_group": proposal.get("competition_group", ""),
                })
            except Exception as exc:
                self.graph.log_event("planner_rejected", {"proposal": proposal, "error": str(exc)})
                self.emit("planner_rejected", {"reason": str(exc), "role": proposal.get("role", "")})
        return len(self._planned_keys) - before

    @staticmethod
    def _normalize_observed_path(path: str) -> str:
        normalized = path or "/"
        if not normalized.startswith("/"):
            normalized = "/" + normalized
        if normalized != "/":
            normalized = normalized.rstrip("/") or "/"
        return normalized

    def _observed_url_index(self) -> dict:
        """Index observed application paths and their real query parameters."""
        from .research_map import CANARY_VALUES

        index = {}
        for asset in self.graph.list_assets():
            if asset.get("type") not in {"app", "endpoint"}:
                continue
            value = asset.get("value", "")
            if not isinstance(value, str) or not value.startswith(("http://", "https://")):
                continue
            if CANARY_VALUES.search(value):
                continue
            try:
                data = json.loads(asset.get("data") or "{}")
            except (TypeError, ValueError):
                data = {}
            if not isinstance(data, dict) or data.get("source") == "experiment":
                continue
            try:
                parts = urlsplit(value)
                host = (parts.hostname or "").lower()
            except ValueError:
                continue
            if not host:
                continue
            path = self._normalize_observed_path(parts.path)
            entry = index.setdefault((host, path), {"urls": [], "params": {}})
            entry["urls"].append(value)
            for name in data.get("parameters") or []:
                if isinstance(name, str) and name.strip():
                    entry["params"].setdefault(name.strip(), set())
            for name, param_value in parse_qsl(parts.query, keep_blank_values=True):
                if name.strip():
                    entry["params"].setdefault(name.strip(), set()).add(param_value)
        base = urlsplit(self.base_url)
        base_host = (base.hostname or "").lower()
        if base_host:
            index.setdefault(
                (base_host, self._normalize_observed_path(base.path or "/")),
                {"urls": [self.base_url], "params": {}},
            )
        return index

    @staticmethod
    def _validate_research_quality(objective: str, hypothesis: str) -> None:
        text = f"{objective}\n{hypothesis}"
        if re.search(
            r"\b(?:arbitrary|nonexistent|non-existent|random|fabricated|guessed)\b",
            text, re.I,
        ) and re.search(r"\b(?:route|path|url|endpoint|parameter|request)\b", text, re.I):
            raise ValueError("planner must not test arbitrary or nonexistent routes/parameters")
        if re.search(
            r"^(?:test|check|verify|probe|inspect)\s+(?:the\s+)?(?:parameterized\s+|generic\s+|"
            r"observed\s+)?(?:config|endpoint|api|route|url|parameter)(?:\s+(?:endpoint|route|url|api))?[.!]?$",
            objective.strip(), re.I,
        ):
            raise ValueError("planner objective must explain the concrete behavior being tested")
        substantive = re.compile(
            r"(?:leak|expos|disclos|bypass|access[- ]control|authoriz|privilege|sensitive|tenant|"
            r"config|credential|token|secret|redirect|cors|cross-origin|origin|session|internal|"
            r"other user|sibling|malform|inject|xss|ssrf|account takeover|source map|sourcemap|"
            r"debug|verbose|missing (?:auth|authentication|header|check)|unauthenticated (?:access|request))",
            re.I,
        )
        if re.search(r"\b(?:returns?|responds?|yields?|results?\s+in)\s+(?:http\s+)?(?:401|403|404|405|301|302)\b", hypothesis, re.I):
            if not substantive.search(hypothesis):
                raise ValueError("planner hypothesis only predicts expected status behavior")
        if re.search(
            r"\b(?:requires?|needs?|protected (?:by|with)|expects?)\b.*"
            r"\b(?:authentication|auth|api[ -]?key|token|login|session)\b",
            hypothesis, re.I,
        ) and not re.search(
            r"(?:bypass|without|leak|expos|disclos|accepts? unauthenticated|unauthenticated.*(?:access|allow)|"
            r"missing (?:auth|authentication|check)|misconfigur|privilege|other user|sensitive)",
            hypothesis, re.I,
        ):
            raise ValueError("planner hypothesis only states an expected authentication requirement")

    def _validate_planner_goal(self, role: str, goal: dict) -> None:
        encoded = json.dumps(goal, ensure_ascii=False)
        if len(encoded) > 16_000:
            raise ValueError("planner goal exceeds the bounded context size")
        if role in self.METHOD_ROLES and not self.profile.allows_active:
            raise ValueError(f"{role} requires an active execution profile")
        url = goal.get("url")
        if role in self.METHOD_ROLES and not url:
            raise ValueError(f"{role} requires an observed URL")
        observed_entry = None
        if url:
            if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                raise ValueError("planner URLs must be absolute HTTP(S) URLs")
            if self.scope.check_targets([url]):
                raise ValueError("planner URL is outside approved scope")
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            index = self._observed_url_index()
            observed_hosts = {item_host for item_host, _ in index}
            observed_hosts.add(hostname(self.base_url).lower())
            if host not in observed_hosts:
                raise ValueError("planner URL must belong to an observed application")
            path = self._normalize_observed_path(parts.path)
            observed_entry = index.get((host, path))
            if observed_entry is None:
                raise ValueError("planner URL path must match an observed endpoint or application route")
            for name, value in parse_qsl(parts.query, keep_blank_values=True):
                if name not in observed_entry["params"]:
                    raise ValueError(f"planner URL parameter '{name}' was not observed on this route")
                if value:
                    observed_values = {item for item in observed_entry["params"][name] if item}
                    if value not in observed_values:
                        raise ValueError(
                            f"planner URL parameter '{name}' value was not observed; omit invented values"
                        )
            parameter = goal.get("parameter")
            if parameter is not None:
                if not isinstance(parameter, str) or not parameter.strip():
                    raise ValueError("planner parameter must be a non-empty name")
                if parameter not in observed_entry["params"]:
                    raise ValueError(f"planner parameter '{parameter}' was not observed on this route")
        if role == "redirect-reviewer":
            parameter = goal.get("parameter")
            if not parameter:
                raise ValueError("redirect-reviewer requires an observed query parameter")
            if parameter.lower() not in self.REDIRECT_PARAMETER_NAMES:
                raise ValueError("redirect-reviewer parameter is not redirect-like")
        if role in self.MODEL_ROLE_SKILLS:
            objective = goal.get("objective")
            if not isinstance(objective, str) or len(objective.strip()) < 20:
                raise ValueError("model research requires a specific, bounded objective")
            if role == "autonomous-researcher":
                if not url:
                    raise ValueError("autonomous research requires an observed application or service URL")
                if not isinstance(goal.get("hypothesis"), str) or len(goal["hypothesis"].strip()) < 15:
                    raise ValueError("autonomous research requires a falsifiable hypothesis")
                self._validate_research_quality(objective.strip(), goal["hypothesis"].strip())
            if role == "evidence-challenger":
                finding_id = goal.get("finding_id")
                if finding_id is not None:
                    if isinstance(finding_id, bool) or not isinstance(finding_id, int):
                        raise ValueError("challenger finding_id must be an integer")
                    finding = self.graph.get_finding(finding_id)
                    if not finding:
                        raise ValueError("challenger finding was not found")
                    if finding.get("status") not in {"candidate", "duplicate", "needs_review"}:
                        raise ValueError("challenger finding is not an active candidate")
                else:
                    group = goal.get("competition_group")
                    if not isinstance(group, str) or not group.strip():
                        raise ValueError("evidence-challenger requires a finding_id or competition_group")
                    hypotheses = [
                        item for item in self.graph.list_hypotheses()
                        if item.get("competition_group") == group
                    ]
                    hypothesis_ids = {item["id"] for item in hypotheses}
                    experiments = [
                        item for item in self.graph.list_experiments()
                        if item.get("hypothesis_id") in hypothesis_ids
                    ]
                    verdicts = {
                        item.get("verdict") for item in experiments
                        if item.get("status") in {"completed", "failed"}
                    }
                    if not experiments or "negative" not in verdicts or not (verdicts & {"candidate", "reproduced"}):
                        raise ValueError("challenger competition_group lacks completed conflicting evidence")
            for match in re.finditer(r"https?://[^\s<>\"']+", objective):
                if self.scope.check_targets([match.group(0)]):
                    raise ValueError("model objective contains an out-of-scope URL")
            methods = goal.get("methods", [])
            if not isinstance(methods, list) or any(not isinstance(method, str) for method in methods):
                raise ValueError("planner methods must be a list of HTTP method names")
            if any(method.upper() in {"POST", "PUT", "PATCH", "DELETE"} for method in methods):
                raise ValueError("planner cannot authorize state-changing methods")
        if role == "authorization-worker":
            owner, other = goal.get("owner"), goal.get("other")
            if not owner or not other or owner == other:
                raise ValueError("authorization comparison requires two distinct controlled identities")
            self.profile.identity(owner)
            self.profile.identity(other)
        for key in ("rationale", "hypothesis", "next_step", "experiment"):
            if key in goal and not isinstance(goal[key], str):
                raise ValueError(f"planner goal field {key} must be text")
        if "asset_id" in goal and (isinstance(goal["asset_id"], bool) or not isinstance(goal["asset_id"], int)):
            raise ValueError("planner asset_id must be an integer")

    def _asset_for_goal(self, goal: dict) -> Optional[int]:
        url = goal.get("url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            return None
        target = urlsplit(url)
        target_key = ((target.hostname or "").lower(), self._normalize_observed_path(target.path))
        assets = self.graph.list_assets()
        for asset in assets:
            if asset["type"] == "endpoint" and asset["value"] == url:
                return int(asset["id"])
        for asset in assets:
            if asset["type"] not in {"app", "endpoint"}:
                continue
            value = asset.get("value", "")
            if not isinstance(value, str) or not value.startswith(("http://", "https://")):
                continue
            parts = urlsplit(value)
            if ((parts.hostname or "").lower(), self._normalize_observed_path(parts.path)) == target_key:
                return int(asset["id"])
        return None

    def build_report(self, stopped_reason: str = "complete") -> dict:
        return {
            "schema_version": 2, "run_id": self.run_id,
            "target": self.profile.target, "execution": self.profile.execution.value,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "stopped_reason": stopped_reason,
            "summary": self.graph.summary(), "control": self.queue.run_snapshot(self.run_id),
            "coverage": self.graph.coverage(), "findings": self.graph.list_findings(),
            "tasks": self.graph.list_tasks(), "duplicate_clusters": self.dedup.clusters(),
            "hypotheses": self.graph.list_hypotheses(), "experiments": self.graph.list_experiments(),
            "service_map": self._service_map_data(),
            "notice": (
                "Candidates and needs_review items require independent reproduction and operator "
                "verification before disclosure. Evidence artifacts are encrypted in the run directory."
            ),
        }

    def save_report(self) -> Path:
        if not self._report:
            self._report = self.build_report(self.status)
        path = self.run_dir / "report.json"
        path.write_text(json.dumps(self._report, indent=2, ensure_ascii=False), encoding="utf-8")
        os.chmod(path, 0o600)
        return path

    def save_markdown(self) -> Path:
        path = self.run_dir / "report.md"
        content = MarkdownReporter(self.graph, self.store).build(
            self.profile.target, self.run_id, redacted=True,
        )
        path.write_text(content, encoding="utf-8")
        os.chmod(path, 0o600)
        return path

    def snapshot(self) -> dict:
        from .config import AgentConfig

        control = self.queue.run_snapshot(self.run_id)
        models = [
            {"name": profile.name, "provider": profile.provider, "model": profile.model}
            for profile in AgentConfig.load().resolve_chain()
        ]
        return {
            **control, "run_id": self.run_id, "target": self.profile.target,
            "operator_goals": self.profile.notes,
            "research_direction": self.profile.source.get("operator_goals", ""),
            "status": self.status, "summary": self.graph.summary(),
            "findings": self.graph.list_findings(), "assets": self.graph.list_assets(),
            "facts": self.graph.list_facts()[-200:],
            "hypotheses": self.graph.list_hypotheses(), "experiments": self.graph.list_experiments(),
            "service_map": self._service_map_data(),
            "agents": self.graph.list_agents(), "tasks": self.graph.list_tasks(),
            "coverage": self.graph.coverage(), "duplicate_clusters": self.dedup.clusters(),
            "models": models, "total_model_tokens": self._total_model_tokens,
            "model_token_budget": self.config.max_total_tokens,
            "research_rounds": self.config.research_rounds,
            "target_health": self.health.snapshot(),
            "route_portfolio": self.routes.snapshot(12),
        }
