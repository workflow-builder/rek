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

    advisory_leads = _unique([
        {"content": _clip(fact.get("content"), 240)}
        for fact in snapshot.get("facts", [])
        if fact.get("source") == "advisory-lead"
    ], lambda item: item["content"], 8)

    observed_api_endpoints = []
    for asset in snapshot.get("assets", []):
        if asset.get("type") != "endpoint":
            continue
        try:
            import json as _json
            meta = _json.loads(asset.get("data") or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(meta, dict) or meta.get("source") != "js-analysis":
            continue
        observed_api_endpoints.append({
            "url": _clip(asset.get("value"), 220),
            "method": meta.get("observed_method", "GET"),
            "parameters": (meta.get("parameters") or [])[:8],
        })
    observed_api_endpoints = _unique(observed_api_endpoints, lambda item: item["url"], 20)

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
        "advisory_leads_unverified": advisory_leads,
        "js_observed_endpoints": observed_api_endpoints,
        "route_portfolio": snapshot.get("route_portfolio", [])[:12],
        "target_health_paused": snapshot.get("target_health", [])[:8],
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
    def __init__(self, client: Optional[LLMClient] = None, state_filter=None):
        self.client = client or LLMClient()
        self.state_filter = state_filter

    def propose(self, engine) -> list[dict]:
        state = planner_state(engine)
        if self.state_filter is not None:
            state = self.state_filter(state, engine)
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
- js-analyst + api-recon: fetch an observed application URL and its public JS bundles/source maps to extract real API endpoints, parameter names, base URLs and version-based advisory leads (goal only needs url).
- api-differential + api-recon: bounded read-only GET auth-filter and normalization differential on one observed non-PII API endpoint URL (goal needs url; PII/customer-record paths are automatically excluded from path rewriting and HTTP-200 error envelopes/SPA shells never count as bypasses).
Advisory leads in advisory_leads_unverified are version-match hints only: never turn a CVE into a claim without proving the vulnerable API or DOM behavior in an observed response. URLs in js_observed_endpoints are observed from scripts and are valid planner URLs.
Portfolio and health rules:
- Use route_portfolio to avoid repeating directions already marked falsified or blocked; reopen a blocked/falsified direction ONLY when new concrete evidence or a materially different mechanism justifies it, and state what changed.
- Never propose URLs on hosts listed in target_health_paused (WAF Turnstile/rate-limit cooldown is active — proposing more requests there wastes budget).
- Build serial chains: only propose downstream exploit steps after prerequisite facts/findings exist in the brief; later steps must use real observed outputs.
Allowed exploit construction roles:
- exploit-agent + exploit-construction: short-lived model-driven exploit mission to construct custom PoCs via sandboxed scripts, live CVE/report intel tools and differential probes. Include a concrete url, narrow outcome objective, falsifiable hypothesis and specific constraints (e.g. read-only, non-destructive).
- exploit-mission + exploit-construction: deterministic context-aware exploit synthesizer proven by independent replay (vuln_class: xss with browser marker verification, ssti with arithmetic canary, cmdi with non-destructive shell arithmetic, or sqli with boolean differential). Goal needs observed url, observed parameter (optional for ssti/cmdi/sqli), and vuln_class.
Each item must be:
{"role":"autonomous-researcher|exploit-agent|evidence-challenger|cors-reviewer|redirect-reviewer|misconfiguration-analyst|js-analyst|api-differential|exploit-mission","skill":"<matching skill above>","goal":{"url":"EXACT observed URL with no invented path or query value","objective":"one narrow behavior to test","hypothesis":"falsifiable statement predicting a concrete vulnerability-relevant effect","experiment":"short experiment name","next_step":"decision this result will inform","methods":["GET"]},"rationale":"cite the specific observed route, script, flow, service or experiment that justifies this work","competition_group":"optional shared hypothesis id","priority":1}
Strict URL rule: copy a URL from the brief's observed endpoints/services. Never invent path segments, object IDs or query parameter values. If an observed URL has a parameter with an empty/example value, do not fill in an arbitrary value; use the exact observed URL and let the research worker test from evidence.
For autonomous-researcher, state a concrete abuse or failure hypothesis (for example: exposed source map discloses internal code; sibling-tenant config leaks to unauthenticated GET; SSO/redirect parameter trusts an external destination). Reject your own proposal if it is only 'endpoint returns 403/404', 'requires an API key', 'test arbitrary/nonexistent route', 'test a parameterized endpoint', or a generic checklist item.
Prefer observed APIs, service boundaries, object ownership, SSO/OAuth returns, transaction logic and sensitive JavaScript flows. Downgrade marketing pages, fixed advertising redirects, hardening headers, generated canary URLs and generic reflection checks. Never propose state-changing routes, credential use, user-object enumeration, purchases, opt-ins, transfers, callbacks or targets outside state.
For a valuable uncertain question, assign two different experiments the same competition_group so independent workers can challenge each other. Stop a line with repeated negative or inconclusive evidence unless new facts change the rationale. If no useful new experiment remains, return []."""
        messages = [user_text(json.dumps(state, default=str))]
        from .playbook import load_operator_playbook
        pb = load_operator_playbook(9000, run_dir=getattr(engine, "run_dir", None))
        if pb:
            messages.append(user_text(
                "Operator playbook & falsified ledger — apply the scope, exclusion, role-suitability, and falsified-lead rules "
                "in this operator-supplied context for the current engagement; never re-propose falsified leads or roles excluded here:\n" + pb
            ))
        response = self.client.chat(system, messages, [])
        text = (response.text or "").strip()
        import re as _re
        text = _re.sub(r"<think>.*?</think>", "", text, flags=_re.S).strip()
        # Also strip an unclosed trailing <think> if reasoning consumed budget
        if text.startswith("<think>") and "</think>" not in text:
            text = ""

        def _repair_json(s: str) -> str:
            # Remove trailing commas before ] or } (outside string literals best-effort via simple regex on non-quote-adjacent text)
            prev = None
            cur = s
            for _ in range(4):
                prev = cur
                cur = _re.sub(r",(\s*[\]\}])", r"\1", cur)
                if cur == prev:
                    break
            return cur

        candidates = []
        candidates.append(text)
        for fm in _re.finditer(r"```(?:json|JSON)?\s*(.*?)```", text, flags=_re.S):
            candidates.append(fm.group(1).strip())
        # Bracket-balanced candidates starting at each '[' (handles prose + embedded arrays)
        for idx, ch in enumerate(text):
            if ch == "[":
                candidates.append(text[idx:])
        value = None
        dec = json.JSONDecoder(strict=False)
        for cand in candidates:
            cand = _repair_json(cand.strip())
            if not cand:
                continue
            try:
                value = json.loads(cand)
                break
            except ValueError:
                pass
            # Try raw_decode prefix (ignores trailing prose after complete JSON array/object)
            for start_pos, cch in enumerate(cand):
                if cch in "[{":
                    try:
                        val, _end = dec.raw_decode(cand[start_pos:])
                        value = val
                        break
                    except ValueError:
                        continue
            if value is not None:
                break
        if value is None:
            # Last resort: decode individual top-level JSON objects embedded in prose
            objs = []
            for m in _re.finditer(r"\{", text):
                try:
                    obj, _end = dec.raw_decode(text[m.start():])
                    if isinstance(obj, dict) and "goal" in obj:
                        objs.append(obj)
                except ValueError:
                    continue
            if objs:
                value = objs
        if value is None:
            preview = (text[:300] + " ... " + text[-300:]) if len(text) > 620 else text
            raise ValueError(f"model planner returned non-JSON output (stop={getattr(response, 'stop_reason', '')}, len={len(text)}): {preview[:500]!r}")
        if isinstance(value, dict):
            value = value.get("intents") or value.get("experiments") or value.get("proposals") or []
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
