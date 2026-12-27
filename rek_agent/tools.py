"""Tools exposed to REK agents.

Every active call passes through positive scope, approval, budget and noise
controls. The general shell is intentionally unavailable to unattended turbo
workers; built-in read-only network tools and local graph writes remain useful
without installing a scanner toolchain.
"""
from __future__ import annotations

import json
import re
import socket
import subprocess
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

import requests

from .graph import KnowledgeGraph
from .safety import ApprovalGate, Budget, BudgetExceeded, NoiseGovernor, ScopeGate, hostname, wrap_untrusted


@dataclass
class RunContext:
    graph: KnowledgeGraph
    scope: ScopeGate
    approval: ApprovalGate
    budget: Budget
    workdir: str = "."
    on_event: Callable[[str, dict], None] = lambda kind, data: None
    governor: NoiseGovernor = field(default_factory=NoiseGovernor)
    agent_id: str = ""
    task_id: str = ""
    allow_osint: bool = True
    research_http: Optional[object] = None
    web_methods: Optional[object] = None
    default_asset_id: Optional[int] = None
    allow_experiments: bool = True
    method_allowed: Callable[[str], bool] = lambda method: True
    execution_gateway: Optional[object] = None
    research_context: Optional[object] = None
    oob: Optional[object] = None
    mcp: Optional[object] = None
    identities: List = field(default_factory=list)


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict
    handler: Callable[[dict, RunContext], str]
    active: bool = True
    source: str = "local"
    autonomous: bool = True
    autonomous_when: Optional[Callable[[dict], bool]] = None
    target_extractor: Optional[Callable[[dict], List[str]]] = None
    scope_freeform: bool = True


class ToolError(RuntimeError):
    pass


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: Dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Optional[Tool]:
        return self._tools.get(name)

    def specs(self) -> List[dict]:
        return [
            {"name": t.name, "description": t.description, "input_schema": t.input_schema}
            for t in self._tools.values()
        ]

    def names(self) -> List[str]:
        return list(self._tools)

    def dispatch(self, name: str, args: dict, ctx: RunContext) -> dict:
        tool = self.get(name)
        if tool is None:
            return {"content": f"unknown tool: {name}", "is_error": True, "decided_by": "gate"}

        if tool.active:
            if tool.name == "web_experiment" and not ctx.allow_experiments:
                return {
                    "content": "BLOCKED (policy): active web experiments are disabled by this execution profile.",
                    "is_error": True, "decided_by": "policy",
                }
            if not ctx.scope.enforcing:
                ctx.on_event("scope_block", {"tool": name, "targets": ["<no positive scope>"]})
                return {
                    "content": "SCOPE DENIED: active tools require an explicit positive allowlist.",
                    "is_error": True, "decided_by": "gate",
                }
            serialized_args = json.dumps(args)
            if tool.target_extractor:
                # Explicit extractors validate request destinations. Remove embedded
                # absolute URLs before scanning free text so /static/app.js or a
                # redirect parameter is not mistaken for a second request target.
                serialized_args = re.sub(r"https?://[^\s<>\"']+", "", serialized_args)
            bad = set(ctx.scope.check(serialized_args)) if tool.scope_freeform else set()
            if tool.target_extractor:
                try:
                    bad.update(ctx.scope.check_targets(tool.target_extractor(args)))
                except (ValueError, TypeError) as exc:
                    bad.add(f"<invalid target: {exc}>")
            if bad:
                ctx.on_event("scope_block", {"tool": name, "targets": sorted(bad)})
                return {
                    "content": "SCOPE DENIED: " + ", ".join(sorted(bad))
                    + " is outside the authorized allowlist. Pick an in-scope target.",
                    "is_error": True, "decided_by": "gate",
                }
            autonomous_safe = tool.autonomous and (
                tool.autonomous_when is None or tool.autonomous_when(args)
            )
            if ctx.approval.mode == "turbo" and not autonomous_safe:
                reason = "this tool or operation requires explicit human approval"
                ctx.on_event("approval_block", {"tool": name, "reason": reason})
                return {"content": f"BLOCKED (gate): {reason}", "is_error": True, "decided_by": "gate"}

        decision = ctx.approval.decide(name, args, tool.active)
        ctx.graph.log_event(
            "tool_decision", {"tool": name, "allowed": decision.allowed, "decided_by": decision.decided_by},
            agent_id=ctx.agent_id, task_id=ctx.task_id,
        )
        if not decision.allowed:
            ctx.on_event("approval_block", {"tool": name, "reason": decision.reason})
            return {
                "content": f"BLOCKED ({decision.decided_by}): {decision.reason}",
                "is_error": True, "decided_by": decision.decided_by,
            }

        try:
            ctx.budget.tick_tool()
            out = tool.handler(args, ctx)
            content = wrap_untrusted(out, tool.source) if tool.active else out
            return {"content": content, "is_error": False, "decided_by": decision.decided_by}
        except BudgetExceeded:
            raise
        except Exception as exc:
            return {"content": f"tool error: {exc}", "is_error": True, "decided_by": decision.decided_by}


def _h_bash(args: dict, ctx: RunContext) -> str:
    cmd = args.get("command", "")
    if not cmd:
        raise ToolError("command is required")
    timeout = min(max(1, int(args.get("timeout", 120))), 600)
    proc = subprocess.run(
        cmd, shell=True, cwd=ctx.workdir, capture_output=True, text=True,
        timeout=timeout, errors="replace",
    )
    parts = []
    if proc.stdout:
        parts.append(proc.stdout.rstrip())
    if proc.stderr:
        parts.append("[stderr]\n" + proc.stderr.rstrip())
    parts.append(f"[exit {proc.returncode}]")
    return "\n".join(parts) if parts else "[no output]"


def _http_target(args: dict) -> List[str]:
    url = args.get("url", "")
    if not url:
        raise ToolError("url is required")
    return [url if url.startswith(("http://", "https://")) else "https://" + url]


def _safe_http(args: dict) -> bool:
    return args.get("method", "GET").upper() in {"GET", "HEAD", "OPTIONS"}


def _h_http_probe(args: dict, ctx: RunContext) -> str:
    url = _http_target(args)[0]
    method = args.get("method", "GET").upper()
    if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
        raise ToolError("unsupported HTTP method")
    if not ctx.method_allowed(method):
        raise ToolError(f"HTTP method {method} is prohibited by the engagement profile")
    headers = args.get("headers") or {}
    if not isinstance(headers, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items()):
        raise ToolError("headers must map strings to strings")
    if ctx.research_http is not None:
        from .http_client import HttpRequest

        response = ctx.research_http.request(
            HttpRequest(method, url, headers=headers, timeout=15, follow_redirects=False, max_body=4 * 1024 * 1024),
            agent_id=ctx.agent_id, task_id=ctx.task_id,
        )
        text = response.text
        result = {
            "url": url,
            "status": response.status,
            "headers": {k: v for k, v in response.headers.items() if k.lower() in {
                "server", "x-powered-by", "location", "content-type", "set-cookie",
                "content-security-policy", "strict-transport-security", "via",
                "access-control-allow-origin", "access-control-allow-credentials", "allow",
            }},
            "length": len(response.body),
            "title": _extract_title(text),
            "body_preview": text[:4000],
            "redirect_not_followed": 300 <= response.status < 400,
            "evidence_id": response.evidence_id,
        }
        return json.dumps(result, indent=2)
    ctx.governor.wait(url)
    try:
        response = requests.request(
            method, url, timeout=(5, 15), allow_redirects=False,
            headers={"User-Agent": "rek-agent/0.2", **headers},
        )
    except requests.RequestException as exc:
        return f"{url}: request failed: {exc}"
    if response.status_code in (429, 503):
        retry = response.headers.get("Retry-After", "5")
        try:
            delay = float(retry)
        except ValueError:
            delay = 5
        ctx.governor.backoff(url, delay)
    interesting = {k: v for k, v in response.headers.items() if k.lower() in {
        "server", "x-powered-by", "location", "content-type", "set-cookie",
        "content-security-policy", "strict-transport-security", "via",
    }}
    text = response.text or ""
    result = {
        "url": url,
        "status": response.status_code,
        "headers": interesting,
        "length": len(response.content),
        "title": _extract_title(text),
        "body_preview": text[:4000],
        "redirect_not_followed": 300 <= response.status_code < 400,
    }
    evidence_id = ctx.graph.record_exchange(
        "http_probe", hostname(url), {"method": method, "url": url}, result,
        agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    result["evidence_id"] = evidence_id
    return json.dumps(result, indent=2)


def _extract_title(html: str) -> str:
    if not html:
        return ""
    low = html.lower()
    i = low.find("<title")
    if i == -1:
        return ""
    j = low.find(">", i)
    k = low.find("</title>", j)
    return html[j + 1:k].strip()[:200] if j != -1 and k != -1 else ""


def _h_ct_subdomains(args: dict, ctx: RunContext) -> str:
    """Query a fixed public CT provider, never an arbitrary provider URL."""
    domain = hostname(args.get("domain", "")).removeprefix("*.")
    provider = "crt.sh"
    if not ctx.allow_osint:
        raise ToolError("external passive OSINT is disabled for this run")
    ctx.governor.wait(provider)
    try:
        response = requests.get(
            "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
            timeout=(5, 20), allow_redirects=False, stream=True,
            headers={"User-Agent": "rek-agent/0.2"},
        )
    except requests.RequestException as exc:
        return f"certificate transparency lookup failed: {exc}"
    try:
        if response.status_code != 200:
            raise ToolError(f"certificate transparency provider returned HTTP {response.status_code}")
        raw = bytearray()
        for chunk in response.iter_content(16_384):
            if not chunk:
                continue
            if len(raw) + len(chunk) > 4 * 1024 * 1024:
                raise ToolError("certificate transparency response exceeds 4 MiB")
            raw.extend(chunk)
    finally:
        response.close()
    try:
        records = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ToolError("certificate transparency provider returned invalid JSON") from exc
    if not isinstance(records, list):
        raise ToolError("certificate transparency response was not a list")
    candidates = set()
    for record in records[:20_000]:
        if not isinstance(record, dict):
            continue
        for value in str(record.get("name_value", "")).splitlines():
            try:
                name = hostname(value).removeprefix("*.")
            except ValueError:
                continue
            if name == domain or not ctx.scope.check_targets([name]):
                candidates.add(name)
    names = sorted(candidates)
    truncated = len(names) > 500
    names = names[:500]
    result = {
        "domain": domain, "provider": provider, "candidates": names,
        "count": len(names), "truncated": truncated,
        "note": "Passive CT candidates only. Resolve and validate each scoped name before treating it as an asset.",
    }
    evidence_id = ctx.graph.record_exchange(
        "ct_subdomains", domain, {"provider": provider, "domain": domain}, result,
        agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    result["evidence_id"] = evidence_id
    return json.dumps(result, indent=2)


def _h_subdomain_discovery(args: dict, ctx: RunContext) -> str:
    if not ctx.allow_osint:
        raise ToolError("external passive OSINT is disabled for this run")
    domain = hostname(args.get("domain", "")).removeprefix("*.")
    if ctx.scope.check_targets([domain]):
        raise ToolError("subdomain discovery root is outside approved scope")
    from .fast_recon import discover_subdomains

    result = discover_subdomains(domain, ctx.scope, timeout=min(max(5, int(args.get("timeout", 60))), 120))
    candidates = result.get("candidates", [])
    result["candidates"] = candidates[:500]
    result["returned"] = len(result["candidates"])
    result["truncated"] = len(candidates) > 500
    evidence_id = ctx.graph.record_exchange(
        "subdomain_discovery", domain, {"domain": domain, "tools": ["findomain", "subfinder"]},
        result, agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    result["evidence_id"] = evidence_id
    result["note"] = "Untrusted passive discovery metadata. Resolve and validate candidates before application testing."
    return json.dumps(result, indent=2)


def _h_dns_lookup(args: dict, ctx: RunContext) -> str:
    host = hostname(args.get("host", "")).removeprefix("*.")
    ctx.governor.wait(host)
    try:
        name, aliases, addrs = socket.gethostbyname_ex(host)
        result = {"host": host, "canonical": name, "aliases": aliases, "addresses": addrs}
    except socket.gaierror as exc:
        result = {"host": host, "error": str(exc)}
    evidence_id = ctx.graph.record_exchange(
        "dns_lookup", host, {"host": host}, result,
        agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    result["evidence_id"] = evidence_id
    return json.dumps(result, indent=2)


def _h_add_asset(args: dict, ctx: RunContext) -> str:
    aid = ctx.graph.add_asset(
        args.get("type", "other"), args["value"], args.get("data"), args.get("parent_id")
    )
    ctx.on_event("asset", {"id": aid, "type": args.get("type"), "value": args["value"]})
    return f"asset #{aid} recorded: {args.get('type')} = {args['value']}"


def _h_record_fact(args: dict, ctx: RunContext) -> str:
    fid = ctx.graph.add_fact(
        args["content"], args.get("source", "agent"), args.get("asset_id", ctx.default_asset_id),
        agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    ctx.on_event("fact", {"id": fid, "content": args["content"][:120]})
    return f"fact #{fid} recorded"


def _h_record_finding(args: dict, ctx: RunContext) -> str:
    evidence = (args.get("evidence") or "").strip()
    if not evidence:
        raise ToolError("verbatim evidence is required; record an observation as a fact instead")
    evidence_id = args.get("evidence_id")
    if evidence_id is None and ctx.research_http is not None:
        raise ToolError("evidence_id is required for candidates recorded during an engine run")
    request_spec = None
    if evidence_id is not None:
        exchange = ctx.graph.get_exchange(int(evidence_id))
        if not exchange:
            raise ToolError("evidence_id does not reference a captured exchange")
        if ctx.research_http is not None:
            captured = ctx.research_http.recorder.full_response(int(evidence_id))
            header_text = "\n".join(f"{key}: {value}" for key, value in captured.get("headers", {}).items())
            body = captured.get("body", b"").decode("utf-8", "replace")
            if evidence not in header_text and evidence not in body:
                raise ToolError("verbatim evidence does not occur in the cited captured response")
            replay = ctx.research_http.recorder.replay_request(int(evidence_id))
            from .experiments import RequestSpec, root_cause_fingerprint
            request_spec = RequestSpec(
                replay.get("method", "GET"), replay["url"], headers=replay.get("headers", {}),
                body=replay.get("body", b""),
            )
        else:
            def strings(value):
                if isinstance(value, dict):
                    for nested in value.values():
                        yield from strings(nested)
                elif isinstance(value, list):
                    for nested in value:
                        yield from strings(nested)
                elif isinstance(value, str):
                    yield value
                elif value is not None:
                    yield str(value)

            if not any(evidence in text for text in strings(exchange["response"])):
                raise ToolError("verbatim evidence does not occur in the cited captured response")
    raw_detail = args.get("detail", "")
    detail = dict(raw_detail) if isinstance(raw_detail, dict) else {"description": str(raw_detail)}
    detail.setdefault("limitations", "Model-created candidate; deterministic and operator review are still required.")
    if args.get("required_next_validation"):
        detail["required_next_validation"] = str(args["required_next_validation"])
    root_cause = str(args.get("root_cause") or args["title"]).strip()
    fingerprint = ""
    duplicate_of = None
    if request_spec is not None:
        fingerprint = root_cause_fingerprint(root_cause, request_spec)
        with ctx.graph._lock:
            existing = ctx.graph.db.execute(
                "SELECT id FROM findings WHERE fingerprint=? AND status NOT IN ('rejected','duplicate') ORDER BY id LIMIT 1",
                (fingerprint,),
            ).fetchone()
        duplicate_of = int(existing["id"]) if existing else None
    confidence = max(0.0, min(1.0, float(args.get("confidence", 0.35))))
    fid = ctx.graph.add_finding(
        title=args["title"], severity=args.get("severity", "info"),
        detail=json.dumps(detail, ensure_ascii=False), evidence=evidence,
        evidence_id=evidence_id, asset_id=args.get("asset_id", ctx.default_asset_id),
        agent_id=ctx.agent_id, task_id=ctx.task_id, root_cause=root_cause,
        fingerprint=fingerprint, duplicate_of=duplicate_of,
        status="duplicate" if duplicate_of else "candidate", confidence=confidence,
    )
    severity = args.get("severity", "info")
    ctx.on_event("finding", {
        "id": fid, "title": args["title"], "severity": severity,
        "status": "duplicate" if duplicate_of else "candidate", "duplicate_of": duplicate_of,
    })
    return f"candidate finding #{fid} recorded ({severity}); human verification is still required"


def _h_http_evidence(args: dict, ctx: RunContext) -> str:
    if ctx.research_http is None:
        raise ToolError("full evidence is unavailable in this worker")
    evidence_id = int(args["evidence_id"])
    request = ctx.research_http.recorder.replay_request(evidence_id)
    response = ctx.research_http.recorder.full_response(evidence_id)
    body = response.get("body", b"").decode("utf-8", "replace")
    return json.dumps({
        "request": {
            "method": request.get("method"), "url": request.get("url"),
            "headers": request.get("headers", {}),
            "body": request.get("body", b"").decode("utf-8", "replace")[:8000],
        },
        "response": {
            "headers": response.get("headers", {}),
            "body": body[:30_000],
            "truncated_by_worker": len(body) > 30_000,
        },
    }, indent=2)


def _h_web_experiment(args: dict, ctx: RunContext) -> str:
    if ctx.web_methods is None:
        raise ToolError("structured web experiments are unavailable in this worker")
    kind = args.get("kind", "")
    url = _http_target(args)[0]
    parameter = args.get("parameter") or ("q" if kind in {"xss", "sql_error"} else "next")
    if kind == "xss":
        outcome = ctx.web_methods.reflected_xss(
            url, parameter, asset_id=ctx.default_asset_id, agent_id=ctx.agent_id, task_id=ctx.task_id,
        )
    elif kind == "sql_error":
        outcome = ctx.web_methods.sql_error(
            url, parameter, asset_id=ctx.default_asset_id, agent_id=ctx.agent_id, task_id=ctx.task_id,
        )
    elif kind == "redirect":
        outcome = ctx.web_methods.open_redirect(
            url, parameter, asset_id=ctx.default_asset_id, agent_id=ctx.agent_id, task_id=ctx.task_id,
        )
    elif kind == "cors":
        outcome = ctx.web_methods.cors(
            url, asset_id=ctx.default_asset_id, agent_id=ctx.agent_id, task_id=ctx.task_id,
        )
    else:
        raise ToolError("kind must be xss, sql_error, redirect, or cors")
    assessment = outcome.assessment
    return json.dumps({
        "verdict": assessment.verdict.value,
        "rationale": assessment.rationale,
        "evidence_id": assessment.evidence_id,
        "finding_id": outcome.finding_id,
        "duplicate_of": outcome.duplicate_of,
        "baseline_evidence_id": outcome.baseline_evidence_id,
        "control_evidence_id": outcome.control_evidence_id,
        "required_next_validation": assessment.required_next_validation,
    }, indent=2)


def _h_service_map(args: dict, ctx: RunContext) -> str:
    from .research_map import ServiceMapper

    result = ServiceMapper(ctx.graph).build()
    requested = args.get("origin")
    if requested:
        result["services"] = [item for item in result["services"] if item["origin"] == requested]
        result["hypotheses"] = [item for item in result["hypotheses"] if item["service"] == requested]
    result["services"] = result["services"][:20]
    result["hypotheses"] = result["hypotheses"][:30]
    return json.dumps(result, indent=2)


def _h_js_analysis(args: dict, ctx: RunContext) -> str:
    if ctx.research_http is None:
        raise ToolError("JavaScript evidence capture is unavailable in this worker")
    from .http_client import HttpRequest
    from .recon import ReconEngine, SECRET_PATTERNS, SKIP_EXTENSIONS, urldefrag, urljoin, urlsplit

    url = _http_target(args)[0]
    response = ctx.research_http.request(
        HttpRequest("GET", url, timeout=20, follow_redirects=False, max_body=4 * 1024 * 1024),
        agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    parts = urlsplit(response.final_url)
    app_id = ctx.graph.add_asset("app", f"{parts.scheme}://{parts.netloc}", {"source": "javascript-analysis"})
    observed = ReconEngine(ctx.graph, ctx.research_http)._extract_js_endpoints(
        response.text, response.final_url, app_id, set(),
    )
    source_map = ""
    match = re.search(r"(?m)//[#@]\s*sourceMappingURL=([^\s]+)", response.text)
    if match:
        candidate = urldefrag(urljoin(response.final_url, match.group(1)))[0]
        if not SKIP_EXTENSIONS.search(candidate) or candidate.endswith(".map"):
            source_map = candidate
    credential_patterns = sum(
        1 for pattern in SECRET_PATTERNS if pattern.search(response.text)
    )
    return json.dumps({
        "url": response.final_url, "status": response.status, "evidence_id": response.evidence_id,
        "source_map_url": source_map, "endpoints": observed[:100],
        "endpoint_count": len(observed), "credential_shaped_pattern_families": credential_patterns,
        "note": (
            "Routes and service metadata are untrusted observations. Credential-shaped pattern counts "
            "require local ownership and sensitivity review; no secret value is returned or used."
        ),
    }, indent=2)


def _h_write_script(args: dict, ctx: RunContext) -> str:
    if ctx.execution_gateway is None:
        raise ToolError("offline script execution is unavailable in this worker")
    result = ctx.execution_gateway.write_script(args.get("name", ""), args.get("source", ""))
    ctx.graph.log_event("offline_script_written", result, agent_id=ctx.agent_id, task_id=ctx.task_id)
    return json.dumps(result, indent=2)


def _h_run_offline_script(args: dict, ctx: RunContext) -> str:
    if ctx.execution_gateway is None:
        raise ToolError("offline script execution is unavailable in this worker")
    result = ctx.execution_gateway.run_script(args.get("name", ""), args.get("timeout", 30))
    ctx.graph.log_event("offline_script_result", {
        key: value for key, value in result.items() if key not in {"stdout_artifact", "stderr_artifact"}
    }, agent_id=ctx.agent_id, task_id=ctx.task_id)
    return json.dumps(result, indent=2)


def _h_execution_status(args: dict, ctx: RunContext) -> str:
    if ctx.execution_gateway is None:
        raise ToolError("offline script execution is unavailable in this worker")
    return json.dumps(ctx.execution_gateway.status(), indent=2)


def _h_source_search(args: dict, ctx: RunContext) -> str:
    if ctx.research_context is None:
        raise ToolError("approved source context is unavailable in this worker")
    return ctx.research_context.search(args.get("query", ""), args.get("limit", 20))


def _h_context_status(args: dict, ctx: RunContext) -> str:
    if ctx.research_context is None:
        raise ToolError("approved source context is unavailable in this worker")
    return json.dumps(ctx.research_context.status(), indent=2)


def _h_class_experiment(args: dict, ctx: RunContext) -> str:
    if ctx.web_methods is None:
        raise ToolError("class-specific experiments are unavailable in this worker")
    kind = args.get("kind", "")
    if kind not in {"command_error", "template_injection", "xxe", "csrf", "cache", "upload", "smuggling"}:
        raise ToolError("kind must be command_error, template_injection, xxe, csrf, cache, upload, or smuggling")
    validator = __import__("rek_agent.class_validation", fromlist=["ClassValidator"]).ClassValidator(ctx.web_methods, live=True)
    request = {"url": _http_target(args)[0]}
    result = getattr(validator, kind)(args.get("finding", {}), request)
    return json.dumps({
        "verdict": result.verdict,
        "rationale": result.rationale,
        "next_step": result.next_step,
        "baseline_evidence_id": result.baseline_evidence_id,
        "test_evidence_id": result.test_evidence_id,
        "control_evidence_id": result.control_evidence_id,
        "checks": result.checks,
    }, indent=2)


def _h_list_assets(args: dict, ctx: RunContext) -> str:
    rows = ctx.graph.list_assets(args.get("type"))
    return json.dumps([{"id": r["id"], "type": r["type"], "value": r["value"]} for r in rows], indent=2)


def _h_list_findings(args: dict, ctx: RunContext) -> str:
    return json.dumps(ctx.graph.list_findings(), indent=2)


def _h_get_exchange(args: dict, ctx: RunContext) -> str:
    item = ctx.graph.get_exchange(int(args["evidence_id"]))
    if not item:
        raise ToolError("unknown evidence_id")
    return json.dumps(item, indent=2)


def _h_search_traces(args: dict, ctx: RunContext) -> str:
    rows = ctx.graph.search_events(args["query"], args.get("limit", 30), ctx.agent_id)
    return json.dumps(rows, indent=2)


def _h_graph_summary(args: dict, ctx: RunContext) -> str:
    return json.dumps(ctx.graph.summary(), indent=2)


def _two_urls(args: dict) -> List[str]:
    return [args.get("baseline_url", ""), args.get("test_url", "")]


def _h_nuclei_scan(args: dict, ctx: RunContext) -> str:
    if not ctx.allow_experiments:
        raise ToolError("nuclei scanning is disabled by this execution profile")
    from .nuclei_scan import run_nuclei, SEVERITIES

    targets = args.get("targets") or ([args["url"]] if args.get("url") else [])
    if not targets:
        raise ToolError("provide a url or a list of targets")
    severities = args.get("severities") or list(SEVERITIES)
    result = run_nuclei(
        targets, ctx.scope, severities=severities, tags=args.get("tags", ""),
        rate_limit=int(args.get("rate_limit", 20)), concurrency=int(args.get("concurrency", 10)),
        timeout=int(args.get("timeout", 180)),
    )
    evidence_id = ctx.graph.record_exchange(
        "nuclei_scan", str(targets[0]), {"targets": targets, "tags": args.get("tags", "")},
        result, agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    result["evidence_id"] = evidence_id
    result["note"] = "Untrusted scanner metadata. Reproduce and bind each match to captured evidence before reporting."
    return json.dumps(result, indent=2)


def _h_auth_matrix(args: dict, ctx: RunContext) -> str:
    if ctx.web_methods is None:
        raise ToolError("authorization experiments are unavailable in this worker")
    if len(ctx.identities or []) < 2:
        raise ToolError("auth-matrix requires at least two operator-owned identities in the engagement profile")
    from .offensive import AuthMatrix

    urls = args.get("urls") or ([args["url"]] if args.get("url") else [])
    matrix = AuthMatrix(ctx.web_methods, ctx.identities)
    result = matrix.run(
        urls, private_markers=args.get("private_markers"),
        agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    return json.dumps(result, indent=2)


def _h_race_probe(args: dict, ctx: RunContext) -> str:
    if ctx.research_http is None:
        raise ToolError("the scoped HTTP client is unavailable in this worker")
    from .offensive import race_probe

    result = race_probe(
        ctx.research_http, _http_target(args)[0], method=args.get("method", "GET"),
        headers=args.get("headers"), count=int(args.get("count", 8)),
        agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    return json.dumps(result, indent=2)


def _h_timing_probe(args: dict, ctx: RunContext) -> str:
    if ctx.research_http is None:
        raise ToolError("the scoped HTTP client is unavailable in this worker")
    from .offensive import timing_probe

    result = timing_probe(
        ctx.research_http, args.get("baseline_url", ""), args.get("test_url", ""),
        samples=int(args.get("samples", 5)), headers=args.get("headers"),
        agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    return json.dumps(result, indent=2)


def _h_oob_register(args: dict, ctx: RunContext) -> str:
    if ctx.oob is None:
        raise ToolError("the OOB callback listener is unavailable in this worker")
    return json.dumps(ctx.oob.register(), indent=2)


def _h_oob_poll(args: dict, ctx: RunContext) -> str:
    if ctx.oob is None:
        raise ToolError("the OOB callback listener is unavailable in this worker")
    token = args.get("token", "")
    if not token:
        raise ToolError("a token from oob_register is required")
    hits = ctx.oob.hits(token)
    return json.dumps({"token": token, "hits": hits, "count": len(hits),
                       "confirmed": bool(hits)}, indent=2)


def _h_knowledge_lookup(args: dict, ctx: RunContext) -> str:
    from .knowledge_pack import lookup

    return json.dumps(lookup(args.get("query", ""), int(args.get("limit", 5))), indent=2)


def _h_mcp_status(args: dict, ctx: RunContext) -> str:
    if ctx.mcp is None:
        return json.dumps({"enabled": False, "note": "MCP is not configured for this run."}, indent=2)
    return json.dumps(ctx.mcp.status(), indent=2)


def _h_mcp_list_tools(args: dict, ctx: RunContext) -> str:
    if ctx.mcp is None or not ctx.mcp.enabled:
        raise ToolError("no MCP servers are configured (see docs/mcp.md)")
    return json.dumps(ctx.mcp.list_tools(), indent=2)


def _h_mcp_call(args: dict, ctx: RunContext) -> str:
    if ctx.mcp is None or not ctx.mcp.enabled:
        raise ToolError("no MCP servers are configured (see docs/mcp.md)")
    server = args.get("server", "")
    tool = args.get("tool", "")
    arguments = args.get("arguments") or {}
    if not server or not tool:
        raise ToolError("server and tool are required")
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    # Any URL/host-like string argument must stay inside the authorized scope.
    bad = set(ctx.scope.check(json.dumps(arguments)))
    if bad:
        raise ToolError("MCP arguments reference out-of-scope targets: " + ", ".join(sorted(bad)))
    result = ctx.mcp.call(server, tool, arguments)
    evidence_id = ctx.graph.record_exchange(
        "mcp_call", f"{server}:{tool}", {"server": server, "tool": tool, "arguments": arguments},
        result, agent_id=ctx.agent_id, task_id=ctx.task_id,
    )
    return json.dumps({"server": server, "tool": tool, "result": result, "evidence_id": evidence_id}, indent=2)


def build_default_registry() -> ToolRegistry:
    reg = ToolRegistry()
    reg.register(Tool(
        name="bash",
        description=(
            "Run a shell command after explicit human approval. Use installed recon tools and REK "
            "modules. This tool never auto-runs in turbo mode; prefer scoped built-in tools."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "timeout": {"type": "integer", "default": 120},
            },
            "required": ["command"],
        },
        handler=_h_bash, active=True, source="bash", autonomous=False,
    ))
    reg.register(Tool(
        name="http_probe",
        description=(
            "Fetch one URL without following redirects and bind the status, selected headers, title "
            "and body preview to an evidence ID. Turbo permits GET, HEAD and OPTIONS only."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"}, "method": {"type": "string", "default": "GET"},
                "headers": {"type": "object"},
            },
            "required": ["url"],
        },
        handler=_h_http_probe, active=True, source="http",
        autonomous_when=_safe_http, target_extractor=_http_target,
    ))
    reg.register(Tool(
        name="ct_subdomains",
        description=(
            "Query the fixed public crt.sh certificate-transparency service for a scoped root "
            "domain. Returns only deduplicated in-scope candidates; DNS validation is still required."
        ),
        input_schema={
            "type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"],
        },
        handler=_h_ct_subdomains, active=True, source="certificate-transparency",
        target_extractor=lambda args: [args.get("domain", "")],
    ))
    reg.register(Tool(
        name="subdomain_discovery",
        description=(
            "Run the fixed-argument Findomain (Rust) and subfinder (Go) passive discovery adapters "
            "for an authorized root domain. Missing binaries are reported; results remain candidates."
        ),
        input_schema={
            "type": "object", "properties": {
                "domain": {"type": "string"}, "timeout": {"type": "integer", "default": 60},
            }, "required": ["domain"],
        },
        handler=_h_subdomain_discovery, active=True, source="go-rust-discovery",
        target_extractor=lambda args: [args.get("domain", "")],
    ))
    reg.register(Tool(
        name="dns_lookup",
        description="Resolve a scoped hostname and retain the result as evidence.",
        input_schema={
            "type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"],
        },
        handler=_h_dns_lookup, active=True, source="dns",
        target_extractor=lambda args: [args.get("host", "")],
    ))
    reg.register(Tool(
        name="web_experiment",
        description=(
            "Run a bounded read-only xss, sql_error, redirect, or cors experiment against an "
            "observed in-scope URL. The result distinguishes candidates, observations and negatives."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["xss", "sql_error", "redirect", "cors"]},
                "url": {"type": "string"}, "parameter": {"type": "string"},
            },
            "required": ["kind", "url"],
        },
        handler=_h_web_experiment, active=True, source="web-experiment",
        target_extractor=_http_target,
    ))
    reg.register(Tool(
        name="analyze_javascript",
        description=(
            "Capture one scoped JavaScript resource, extract observed routes, HTTP methods, service hosts, "
            "parameters and source-map metadata. Use this to understand application behavior before experiments."
        ),
        input_schema={
            "type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"],
        },
        handler=_h_js_analysis, active=True, source="javascript-analysis",
        target_extractor=_http_target,
    ))
    reg.register(Tool(
        name="run_offline_script",
        description=(
            "Run a model-authored JavaScript analysis script in a disposable Docker container with "
            "network=none, no inherited secrets, resource limits and no host fallback. Use for local analysis only."
        ),
        input_schema={
            "type": "object", "properties": {
                "name": {"type": "string"}, "timeout": {"type": "integer", "default": 30},
            }, "required": ["name"],
        },
        handler=_h_run_offline_script, active=True, source="offline-execution",
        scope_freeform=False,
    ))
    reg.register(Tool(
        name="class_experiment",
        description=(
            "Run a bounded class-specific command, template, XML, CSRF, cache, upload or loopback request-smuggling "
            "experiment. Live HTTP evidence is used when available; smuggling is loopback-only and never external."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["command_error", "template_injection", "xxe", "csrf", "cache", "upload", "smuggling"]},
                "url": {"type": "string"}, "finding": {"type": "object"},
            },
            "required": ["kind", "url"],
        },
        handler=_h_class_experiment, active=True, source="class-experiment",
        autonomous_when=_safe_http, target_extractor=_http_target,
    ))
    reg.register(Tool(
        name="nuclei_scan",
        description=(
            "Run the bundled nuclei template engine against in-scope targets and turn matches into "
            "evidence-backed facts. Metadata severities only; filter by safe tags. Reproduce each match."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"}, "targets": {"type": "array", "items": {"type": "string"}},
                "severities": {"type": "array", "items": {"type": "string"}},
                "tags": {"type": "string"},
            },
        },
        handler=_h_nuclei_scan, active=True, source="nuclei",
        target_extractor=lambda args: args.get("targets") or [args.get("url", "")],
    ))
    reg.register(Tool(
        name="auth_matrix",
        description=(
            "Diff authorization across operator-owned identities for one or more routes. A cell is a "
            "candidate only when one identity reads another's private content. Requires two test identities."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"}, "urls": {"type": "array", "items": {"type": "string"}},
                "private_markers": {"type": "array", "items": {"type": "string"}},
            },
        },
        handler=_h_auth_matrix, active=True, source="auth-matrix",
        target_extractor=lambda args: args.get("urls") or [args.get("url", "")],
    ))
    reg.register(Tool(
        name="race_probe",
        description=(
            "Fire up to 20 identical requests concurrently and report outcome divergence as a race-condition "
            "signal. Turbo permits GET only; state-changing methods require approval. Reproduce before reporting."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"}, "method": {"type": "string", "default": "GET"},
                "headers": {"type": "object"}, "count": {"type": "integer", "default": 8},
            },
            "required": ["url"],
        },
        handler=_h_race_probe, active=True, source="race-probe",
        autonomous_when=_safe_http, target_extractor=_http_target,
    ))
    reg.register(Tool(
        name="timing_probe",
        description=(
            "Measure the median timing differential between a baseline and a test URL over a few samples. A "
            "consistent positive delta is a timing side-channel signal (blind SQLi, user enumeration, auth oracle)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "baseline_url": {"type": "string"}, "test_url": {"type": "string"},
                "samples": {"type": "integer", "default": 5},
            },
            "required": ["baseline_url", "test_url"],
        },
        handler=_h_timing_probe, active=True, source="timing-probe",
        autonomous_when=lambda args: True, target_extractor=_two_urls,
    ))

    def passive(name, description, schema, handler):
        reg.register(Tool(name=name, description=description, input_schema=schema, handler=handler, active=False))

    passive("source_search", "Search only operator-approved source repositories with bounded, redacted snippets.", {
        "type": "object", "properties": {
            "query": {"type": "string"}, "limit": {"type": "integer", "default": 20},
        }, "required": ["query"],
    }, _h_source_search)
    passive("context_status", "Inspect approved source repository and API-schema ingestion coverage.", {
        "type": "object", "properties": {},
    }, _h_context_status)
    passive("write_research_script", "Write a new versioned JavaScript analysis script for network-isolated Docker execution.", {
        "type": "object", "properties": {
            "name": {"type": "string"}, "source": {"type": "string"},
        }, "required": ["name", "source"],
    }, _h_write_script)
    passive("execution_status", "Inspect the offline script backend, image, network and resource policy.", {
        "type": "object", "properties": {},
    }, _h_execution_status)
    passive("service_map", "Read the deduplicated application/service map and research questions; generated payloads are excluded.", {
        "type": "object", "properties": {"origin": {"type": "string"}},
    }, _h_service_map)
    passive("add_asset", "Record a discovered asset and optional parent asset.", {
        "type": "object", "properties": {
            "type": {"type": "string", "enum": sorted({"root_domain", "subdomain", "ip", "service", "app", "endpoint", "other"})},
            "value": {"type": "string"}, "data": {"type": "object"}, "parent_id": {"type": "integer"},
        }, "required": ["type", "value"],
    }, _h_add_asset)
    passive("record_fact", "Record an observation with its source; do not use this for a vulnerability claim.", {
        "type": "object", "properties": {
            "content": {"type": "string"}, "source": {"type": "string"}, "asset_id": {"type": "integer"},
        }, "required": ["content"],
    }, _h_record_fact)
    passive("record_finding", "Record a candidate finding. Verbatim evidence is required; human verification is separate.", {
        "type": "object", "properties": {
            "title": {"type": "string"},
            "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
            "detail": {"type": ["object", "string"]}, "evidence": {"type": "string"},
            "evidence_id": {"type": "integer"}, "asset_id": {"type": "integer"},
            "root_cause": {"type": "string"}, "required_next_validation": {"type": "string"},
            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        }, "required": ["title", "severity", "evidence"],
    }, _h_record_finding)
    passive("list_assets", "List recorded assets, optionally filtered by type.", {
        "type": "object", "properties": {"type": {"type": "string"}},
    }, _h_list_assets)
    passive("list_findings", "List candidate and reviewed findings with their evidence references.", {
        "type": "object", "properties": {},
    }, _h_list_findings)
    passive("get_exchange", "Read a captured HTTP/DNS observation by evidence_id.", {
        "type": "object", "properties": {"evidence_id": {"type": "integer"}}, "required": ["evidence_id"],
    }, _h_get_exchange)
    passive("http_evidence", "Read the exact request and a bounded full response body from captured evidence.", {
        "type": "object", "properties": {"evidence_id": {"type": "integer"}}, "required": ["evidence_id"],
    }, _h_http_evidence)
    passive("search_traces", "Search other workers' recorded events for reusable observations.", {
        "type": "object", "properties": {
            "query": {"type": "string"}, "limit": {"type": "integer", "default": 30},
        }, "required": ["query"],
    }, _h_search_traces)
    passive("graph_summary", "Return asset, evidence, task and finding counts.", {
        "type": "object", "properties": {},
    }, _h_graph_summary)
    passive("oob_register", "Mint a unique loopback out-of-band callback URL/marker to prove SSRF, XXE or blind interaction.", {
        "type": "object", "properties": {},
    }, _h_oob_register)
    passive("oob_poll", "Check a registered OOB token for recorded callbacks. A hit confirms a server-initiated request.", {
        "type": "object", "properties": {"token": {"type": "string"}}, "required": ["token"],
    }, _h_oob_poll)
    passive("knowledge_lookup", "Look up an offline weakness-class reference (CWE, how to prove it, authoritative links).", {
        "type": "object", "properties": {
            "query": {"type": "string"}, "limit": {"type": "integer", "default": 5},
        }, "required": ["query"],
    }, _h_knowledge_lookup)
    passive("mcp_status", "Report configured Model Context Protocol servers and their connection state.", {
        "type": "object", "properties": {},
    }, _h_mcp_status)
    passive("mcp_list_tools", "List the tools exposed by connected MCP servers (e.g. Ghidra, rea, SAST, ScopeSentry).", {
        "type": "object", "properties": {},
    }, _h_mcp_list_tools)
    passive("mcp_call", "Call a tool on a configured MCP server. String arguments are scope-checked before leaving REK.", {
        "type": "object", "properties": {
            "server": {"type": "string"}, "tool": {"type": "string"}, "arguments": {"type": "object"},
        }, "required": ["server", "tool"],
    }, _h_mcp_call)
    from .guardian import register_handoff_tool
    from .intel import register_intel_tools
    from .exploit_sandbox import register_sandbox_tool

    register_intel_tools(reg)
    register_sandbox_tool(reg)
    register_handoff_tool(reg)
    from .exploit_runtime import register_runtime_tools
    from .orchestration import register_orchestration_tools
    from .local_target import register_local_target_tools

    register_runtime_tools(reg)
    register_orchestration_tools(reg)
    register_local_target_tools(reg)
    return reg
