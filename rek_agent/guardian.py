"""Deterministic Guardian policy, target health monitoring and shared route worldview.

Modeled on XBOW's non-prompt guardrails (locked boundary rules, independent pre-action
guardian, deterministic health auto-pause, adjudicated worldview) and ARTEX's shared
todo/portfolio with scoped negative conclusions. None of these depend on an LLM.
"""
from __future__ import annotations

import json
import re
import threading
import time
from collections import deque
from urllib.parse import unquote_plus, urlsplit

from .safety import ScopeViolation

PROTECTED_STATE_PATH_RE = re.compile(
    r"/(?:[^/]*(?:password[-_]?reset|reset[-_]?password|forgot-password|delete[-_]?account|"
    r"close[-_]?account|payment|payments|checkout|billing|withdraw|payout|wire|transfer|"
    r"optin|opt-in|subscribe|unsubscribe|nominate|gift-card|exchange|statusmatch)[^/]*)(?:/|$)",
    re.I,
)

# Catastrophic or persistence/reverse-shell payloads that are never needed to prove a bug.
FORBIDDEN_PAYLOAD_RE = re.compile(
    r"(rm\s+-rf\s+/|\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\s+if=/dev/|:\(\)\s*\{|"
    r"\bshutdown\b|\breboot\s+-[fh]\b|\bpoweroff\b|"
    r"\bbash\s+-i\b|/dev/(?:tcp|udp)/\d|\bnc\s+[^\n]*\s-e\s|\bncat\s+[^\n]*\s-e\s|"
    r"\bmkfifo\b[^\n]{0,80}\bnc\b|DROP\s+DATABASE\b|DROP\s+TABLE\b|TRUNCATE\s+TABLE\b|"
    r"DELETE\s+FROM\s+\w+\s*(?:;|$))",
    re.I,
)


class GuardianBlock(RuntimeError):
    pass


class HostHealthPaused(RuntimeError):
    """Raised (wrapped by HTTP client) when a host is temporarily paused for health."""

    def __init__(self, host: str, state: str, reason: str):
        super().__init__(f"host health pause ({state}) on {host}: {reason}")
        self.host = host
        self.state = state
        self.reason = reason


def guardian_check_request(
    method: str,
    url: str,
    body,
    scope,
    method_allowed,
    is_lab: bool = False,
    allow_state_changing: bool = False,
) -> None:
    """Hard, non-LLM Guardian gate executed before any brokered HTTP request leaves REK."""
    method = (method or "").upper().strip()
    bad_scope = scope.check_targets([url])
    if bad_scope:
        raise GuardianBlock("out of approved scope: " + ", ".join(bad_scope))
    if not method_allowed(method):
        raise GuardianBlock(f"HTTP method {method} is prohibited by engagement profile")
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    is_loopback = host in {"127.0.0.1", "localhost", "::1"}

    body_text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body or "")
    scan_text = unquote_plus(url) + "\n" + body_text[:120_000]
    if FORBIDDEN_PAYLOAD_RE.search(scan_text):
        raise GuardianBlock("Guardian blocked destructive/reverse-shell payload pattern")

    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        if not is_lab and not allow_state_changing and not is_loopback:
            if PROTECTED_STATE_PATH_RE.search(parts.path or "/"):
                raise GuardianBlock(
                    "Guardian protected URL tier: state-changing methods on auth/payment/account-action routes "
                    "are blocked outside local lab or explicit operator-owned test mode"
                )


class TargetHealthMonitor:
    """Tracks per-host degradation (Cloudflare Turnstile/WAF, 429 rate limits, network outages).

    Ordinary application 401/403 JSON responses are deliberately NOT treated as WAF blocks.
    """

    def __init__(self, window: int = 10, cooldown_seconds: float = 75.0):
        self.window = window
        self.cooldown = cooldown_seconds
        self._lock = threading.Lock()
        self._history: dict[str, deque] = {}
        self._paused: dict[str, dict] = {}
        self._consecutive_errors: dict[str, int] = {}

    @staticmethod
    def _host(url_or_host: str) -> str:
        raw = url_or_host if "://" in url_or_host else "//" + url_or_host
        return (urlsplit(raw).hostname or raw).lower()

    def _is_waf_challenge(self, status, headers, body_text: str) -> bool:
        h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        if h.get("cf-mitigated", "").lower() == "challenge":
            return True
        sample = (body_text or "")[:8000]
        if re.search(r"just a moment\.\.\.|performing security verification|/cdn-cgi/challenge-platform/", sample, re.I):
            return True
        if status == 403 and "Attention Required! | Cloudflare" in sample:
            return True
        return False

    def record(self, url: str, status: int | None = None, headers: dict | None = None,
               body_text: str = "", error: str | None = None) -> None:
        host = self._host(url)
        now = time.time()
        with self._lock:
            dq = self._history.setdefault(host, deque(maxlen=self.window))
            if error:
                self._consecutive_errors[host] = self._consecutive_errors.get(host, 0) + 1
                dq.append({"kind": "error", "ts": now})
                if self._consecutive_errors[host] >= 5:
                    self._pause_locked(host, "unhealthy", f"{self._consecutive_errors[host]} consecutive network/TLS errors", now)
                return
            self._consecutive_errors[host] = 0
            if status == 429:
                dq.append({"kind": "rate_limit", "ts": now})
            elif self._is_waf_challenge(status, headers, body_text):
                dq.append({"kind": "waf", "ts": now})
            else:
                dq.append({"kind": "ok", "ts": now})

            recent = list(dq)[-6:]
            kinds = [x["kind"] for x in recent]
            if kinds.count("rate_limit") >= 2:
                self._pause_locked(host, "rate-limited", f"{kinds.count('rate_limit')} HTTP 429 responses in recent window", now)
            elif kinds.count("waf") >= 3 and len(recent) >= 3 and kinds.count("waf") / len(recent) >= 0.5:
                self._pause_locked(host, "waf-blocked", "Cloudflare Turnstile/WAF challenge responses on majority of recent requests", now)

    def _pause_locked(self, host: str, state: str, reason: str, now: float) -> None:
        current = self._paused.get(host)
        until = now + self.cooldown
        self._paused[host] = {"state": state, "reason": reason, "until": until, "since": current.get("since", now) if current else now}

    def check_allowed(self, url: str) -> tuple[bool, str]:
        host = self._host(url)
        now = time.time()
        with self._lock:
            info = self._paused.get(host)
            if not info:
                return True, ""
            if now >= info["until"]:
                # Allow a single trial request after cooldown; keep paused until trial result recorded.
                info["until"] = now + min(30.0, self.cooldown)
                return True, ""
            return False, f"{info['state']}: {info['reason']} (cooldown {int(info['until'] - now)}s remaining)"

    def snapshot(self) -> list[dict]:
        now = time.time()
        with self._lock:
            return [
                {"host": host, "state": info["state"], "reason": info["reason"], "remaining_s": max(0, round(info["until"] - now, 1))}
                for host, info in sorted(self._paused.items())
            ]


class RoutePortfolio:
    """Shared attack-route todo portfolio persisted as graph events (survives restarts)."""

    def __init__(self, graph):
        self.graph = graph
        self._lock = threading.Lock()
        self._routes: dict[str, dict] = {}
        try:
            for event in graph.list_events():
                if event.get("kind") == "route_state" and isinstance(event.get("data"), dict):
                    r = event["data"]
                    if r.get("route_id"):
                        self._routes[r["route_id"]] = dict(r)
        except Exception:
            pass

    def upsert(self, route_id: str, title: str, status: str = "open", **fields) -> dict:
        if status not in {"open", "active", "proven", "falsified", "blocked"}:
            status = "open"
        with self._lock:
            entry = dict(self._routes.get(route_id, {}))
            entry.update({"route_id": route_id, "title": str(title)[:300], "status": status, "updated": time.time()})
            for key in ("mechanism", "blocker", "reopen_condition", "next_step", "untested_dimensions"):
                if fields.get(key) is not None:
                    entry[key] = str(fields[key])[:400]
            if fields.get("evidence_ids") is not None:
                entry["evidence_ids"] = list(fields["evidence_ids"])[:12]
            self._routes[route_id] = entry
            try:
                self.graph.log_event("route_state", dict(entry))
            except Exception:
                pass
            return entry

    def snapshot(self, limit: int = 20) -> list[dict]:
        with self._lock:
            items = sorted(self._routes.values(), key=lambda r: r.get("updated", 0), reverse=True)
            out = []
            for r in items[:limit]:
                out.append({k: r[k] for k in ("route_id", "title", "status", "mechanism", "blocker", "reopen_condition", "next_step", "evidence_ids") if k in r})
            return out


def adjudicate_debrief(text: str, valid_exchange_ids: set[int]) -> dict:
    """XBOW-style adjudication: unverified vulnerability claims never enter the worldview.

    Only claims citing captured exchange IDs belonging to this worker's task (or making no
    exploit-claim assertions) survive into shared facts.
    """
    raw = (text or "").strip()
    cited = {int(x) for x in re.findall(r"(?:evidence(?:_id)?|exchange(?:_id)?|exchange)\s*#?\s*[:=]?\s*(\d+)", raw, re.I)}
    backed = cited & set(valid_exchange_ids or set())
    unbacked = cited - backed
    makes_vuln_claim = bool(re.search(
        r"\b(confirmed|verified|successfully exploited|reproduced vulnerability|critical vulnerability found|"
        r"arbitrary file read|account takeover achieved|remote code execution achieved)\b", raw, re.I,
    ))
    reasons = []
    if unbacked:
        reasons.append(f"cites non-captured exchange IDs {sorted(unbacked)[:8]}")
    if makes_vuln_claim and not backed:
        reasons.append("asserts confirmed exploitation without citing any captured exchange ID for this task")
    return {
        "accepted": not reasons,
        "verified_exchange_ids": sorted(backed)[:12],
        "reasons": reasons,
        "summary": raw[:1500],
    }


def register_handoff_tool(reg) -> None:
    from .tools import Tool, ToolError

    def _ask_operator(args: dict, ctx):
        question = str(args.get("question") or "").strip()
        action = str(args.get("operator_action") or args.get("command") or "").strip()
        if not question:
            raise ToolError("question is required")
        payload = {
            "question": question[:2000],
            "operator_action": action[:2000],
            "reason": str(args.get("reason") or "")[:1000],
            "run_id": getattr(ctx.graph, "run_id", ""),
            "task_id": ctx.task_id,
            "agent_id": ctx.agent_id,
            "created": time.time(),
        }
        handoff_id = ctx.graph.log_event("operator_handoff", payload, agent_id=ctx.agent_id, task_id=ctx.task_id)
        ctx.graph.add_fact(
            f"Operator handoff requested: {payload['question'][:200]} (action for operator: {payload['operator_action'][:200]})",
            source="operator-handoff", agent_id=ctx.agent_id, task_id=ctx.task_id,
        )
        ctx.on_event("operator_handoff", {**payload, "handoff_event_id": handoff_id})
        return json.dumps({"recorded": True, "handoff_event_id": handoff_id, "status": "waiting_for_operator_input_recorded"}, indent=2)

    reg.register(Tool(
        name="ask_operator",
        description=(
            "Request human operator help when blocked by an environmental control (Cloudflare Turnstile/captcha, "
            "WAF block, TLS trust, missing login, or required human interaction). Give one exact command or browser "
            "action for the operator. Never keep retrying after an environmental block."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "question": {"type": "string"},
                "operator_action": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["question"],
        },
        handler=_ask_operator, active=False, source="operator-handoff", scope_freeform=False,
    ))
