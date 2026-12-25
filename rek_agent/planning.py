"""Optional LLM research planner producing validated engine intents."""
from __future__ import annotations

import json
from typing import Optional

from .providers import LLMClient, user_text

MAX_PLANNER_STATE_CHARS = 32_000


def _clip(value, limit: int) -> str:
    return str(value or "").strip()[:limit]


def _unique(items, key, limit: int) -> list:
    seen, output = set(), []
    for item in items:
        marker = key(item)
        if marker in seen:
            continue
        seen.add(marker)
        output.append(item)
        if len(output) >= limit:
            break
    return output


def _fit_state(state: dict, max_chars: int) -> dict:
    """Drop lower-value tail context until the JSON brief fits the model window."""
    def size() -> int:
        return len(json.dumps(state, default=str))

    def trim(key: str) -> bool:
        if state.get(key):
            state[key].pop()
            return True
        return False

    while size() > max_chars:
        if trim("facts") or trim("experiments") or trim("tasks"):
            continue
        services = state.get("services") or []
        with_endpoints = [item for item in services if item.get("endpoints")]
        if with_endpoints:
            max(with_endpoints, key=lambda item: len(item["endpoints"]))["endpoints"].pop()
            continue
        if trim("research_questions") or trim("hypotheses") or trim("untested_apps"):
            continue
        if services:
            services.pop()
            continue
        break
    return state


def planner_state(engine, max_chars: int = MAX_PLANNER_STATE_CHARS) -> dict:
    """Build a bounded, deduplicated evidence brief for the research coordinator."""
    snapshot = engine.snapshot()
    service_map = snapshot.get("service_map") or {}

    services = []
    for service in service_map.get("services", [])[:16]:
        endpoints = []
        for endpoint in service.get("endpoints", []):
            route = endpoint.get("route") or endpoint.get("url") or ""
            endpoints.append({
                "asset_id": endpoint.get("asset_id"),
                "url": _clip(endpoint.get("url"), 260),
                "route": _clip(route, 180),
                "methods": endpoint.get("methods") or ([endpoint["method"]] if endpoint.get("method") else []),
                "source": endpoint.get("source", ""),
                "parameters": endpoint.get("parameters", [])[:8],
            })
        endpoints = _unique(endpoints, lambda item: (item["url"], tuple(item["methods"])), 4)
        services.append({
            "origin": _clip(service.get("origin"), 180),
            "asset_count": service.get("asset_count", 0),
            "route_count": service.get("route_count", 0),
            "technologies": service.get("technologies", []),
            "endpoints": endpoints,
        })
    services = _unique(services, lambda item: item["origin"], 16)

    research_questions = _unique([
        {
            "statement": _clip(question.get("statement"), 230),
            "kind": question.get("kind", ""),
            "url": _clip(question.get("url"), 230),
            "service": _clip(question.get("service"), 160),
            "research_value": question.get("research_value", 0),
        }
        for question in service_map.get("hypotheses", [])[:24]
    ], lambda item: item["statement"], 16)

    hypotheses = _unique([
        {
            "status": hypothesis.get("status", ""),
            "statement": _clip(hypothesis.get("statement"), 220),
            "rationale": _clip(hypothesis.get("rationale"), 140),
            "source": hypothesis.get("source", ""),
        }
        for hypothesis in snapshot.get("hypotheses", [])[-80:]
    ], lambda item: (item["status"], item["statement"]), 20)

    tasks = _unique([
        {
            "role": task.get("role", ""),
            "skill": task.get("skill", ""),
            "status": task.get("status", ""),
            "goal": _clip(task.get("goal"), 260),
            "result": _clip(task.get("result"), 200),
            "error": _clip(task.get("error"), 140),
        }
        for task in snapshot.get("tasks", [])[-50:]
    ], lambda item: (item["role"], item["status"], item["goal"]), 24)

    experiments = []
    for experiment in snapshot.get("experiments", [])[-120:]:
        if experiment.get("status") not in {"completed", "failed"} and not experiment.get("verdict"):
            continue
        experiments.append({
            "name": _clip(experiment.get("name"), 90),
            "kind": experiment.get("kind", ""),
            "status": experiment.get("status", ""),
            "verdict": experiment.get("verdict", ""),
            "rationale": _clip(experiment.get("rationale"), 150),
        })
    experiments = _unique(experiments, lambda item: (
        item["kind"], item["status"], item["verdict"], item["name"], item["rationale"],
    ), 16)

    facts = _unique([
        {
            "source": fact.get("source", ""),
            "content": _clip(fact.get("content"), 200),
        }
        for fact in snapshot.get("facts", [])[-50:]
    ], lambda item: item["content"], 22)

    coverage_summary = {}
    untested_apps = []
    for item in snapshot.get("coverage", []):
        asset_type = item.get("type", "unknown")
        bucket = coverage_summary.setdefault(asset_type, {"tested": 0, "untested": 0})
        bucket["tested" if item.get("state") == "tested" else "untested"] += 1
        if item.get("type") == "app" and item.get("state") != "tested":
            untested_apps.append(_clip(item.get("value"), 180))
    untested_apps = _unique(untested_apps, lambda value: value, 20)

    state = {
        "target": snapshot.get("target", ""),
        "operator_goals": _clip(snapshot.get("operator_goals", ""), 1200),
        "technologies": service_map.get("technologies", []),
        "technology_guidance": service_map.get("technology_guidance", [])[:12],
        "services": services,
        "research_questions": research_questions,
        "hypotheses": hypotheses,
        "experiments": experiments,
        "shared_facts": facts,
        "findings": [
            {
                "title": _clip(finding.get("title"), 180),
                "status": finding.get("status", ""),
                "root_cause": _clip(finding.get("root_cause"), 120),
                "evidence_id": finding.get("evidence_id"),
            }
            for finding in snapshot.get("findings", [])[:20]
        ],
        "tasks": tasks,
        "coverage_summary": coverage_summary,
        "untested_apps": untested_apps,
        "generated_urls_excluded": bool(service_map.get("generated_urls_excluded")),
        "state_changing_routes_excluded": bool(service_map.get("state_changing_routes_excluded")),
    }
    return _fit_state(state, max_chars)


class ModelPlanner:
    def __init__(self, client: Optional[LLMClient] = None):
        self.client = client or LLMClient()

    def propose(self, engine) -> list[dict]:
        state = planner_state(engine)
        system = """You are REK's research coordinator directing an authorized read-only vulnerability-research team.
Think like an experienced application-security researcher, not a scanner. First understand the observed application, JavaScript and service map. Then choose only high-value, falsifiable questions that can change what the team does next.
Use the service map's technologies and technology_guidance to tailor the next step to the stack: SPA/source-map analysis, Java/.NET object state, Node middleware, PHP routing/session behavior, API Gateway authentication and Cloudflare edge limits are different research paths. Do not turn a stack label into a vulnerability claim.
Operator goals are research priorities, never authorization to expand scope, use credentials, access user data or perform state changes. Follow relevant goals when evidence supports them; otherwise explain the limitation and choose a useful alternative.
Return ONLY a JSON array of up to 5 NEW experiments. Do not repeat completed work, enumerate every endpoint/parameter, or issue a vulnerability-class checklist.
Allowed role/skill pairs:
- autonomous-researcher + web-app-mapping: one focused model-led GET question on one observed application or service flow.
- evidence-challenger + finding-evidence: only when a real candidate finding or conflicting competition_group exists in the brief. Include finding_id or competition_group. If findings is empty and there is no completed conflict, do not use this role.
- cors-reviewer + api-recon: deterministic read-only CORS test on one exact observed endpoint (goal only needs url).
- redirect-reviewer + client-side-security: deterministic read-only redirect test on an exact observed route and an observed redirect-like query parameter (goal needs url and parameter).
- misconfiguration-analyst + security-misconfiguration: deterministic read-only security-header review on one exact observed application URL (goal only needs url).
Each item must be:
{"role":"autonomous-researcher|evidence-challenger|cors-reviewer|redirect-reviewer|misconfiguration-analyst","skill":"<matching skill above>","goal":{"url":"EXACT observed URL with no invented path or query value","objective":"one narrow behavior to test","hypothesis":"falsifiable statement predicting a concrete vulnerability-relevant effect","experiment":"short experiment name","next_step":"decision this result will inform","methods":["GET"]},"rationale":"cite the specific observed route, script, flow, service or experiment that justifies this work","competition_group":"optional shared hypothesis id","priority":1}
Strict URL rule: copy a URL from the brief's observed endpoints/services. Never invent path segments, object IDs or query parameter values. If an observed URL has a parameter with an empty/example value, do not fill in an arbitrary value; use the exact observed URL and let the research worker test from evidence.
For autonomous-researcher, state a concrete abuse or failure hypothesis (for example: exposed source map discloses internal code; sibling-tenant config leaks to unauthenticated GET; SSO/redirect parameter trusts an external destination). Reject your own proposal if it is only 'endpoint returns 403/404', 'requires an API key', 'test arbitrary/nonexistent route', 'test a parameterized endpoint', or a generic checklist item.
Prefer observed APIs, service boundaries, object ownership, SSO/OAuth returns, transaction logic and sensitive JavaScript flows. Downgrade marketing pages, fixed advertising redirects, hardening headers, generated canary URLs and generic reflection checks. Never propose state-changing routes, credential use, user-object enumeration, purchases, opt-ins, transfers, callbacks or targets outside state.
For a valuable uncertain question, assign two different experiments the same competition_group so independent workers can challenge each other. Stop a line with repeated negative or inconclusive evidence unless new facts change the rationale. If no useful new experiment remains, return []."""
        response = self.client.chat(system, [user_text(json.dumps(state, default=str))], [])
        text = response.text.strip()
        if text.startswith("```"):
            text = text.strip("`")
            if text.startswith("json"):
                text = text[4:].strip()
        try:
            value = json.loads(text)
        except ValueError as exc:
            raise ValueError("model planner returned non-JSON output") from exc
        if isinstance(value, dict):
            value = value.get("intents", [])
        if not isinstance(value, list):
            raise ValueError("model planner must return a JSON array")
        proposals = []
        for item in value[:5]:
            if not isinstance(item, dict) or not isinstance(item.get("goal"), dict):
                raise ValueError("invalid planner intent")
            proposals.append({
                "role": item["role"], "skill": item.get("skill", item["role"]),
                "goal": item["goal"], "priority": float(item.get("priority", 10)),
                "rationale": str(item.get("rationale", ""))[:1000],
                "competition_group": str(item.get("competition_group", ""))[:120],
            })
        return proposals
