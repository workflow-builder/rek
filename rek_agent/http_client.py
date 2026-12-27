"""Scoped HTTP research client with full evidence capture and exact replay."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin

import requests

from .artifacts import ArtifactStore, EvidenceRecorder
from .graph import KnowledgeGraph
from .safety import NoiseGovernor, ScopeGate, ScopeViolation


class HttpResearchError(RuntimeError):
    pass


@dataclass
class HttpRequest:
    method: str
    url: str
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    timeout: float = 20.0
    follow_redirects: bool = False
    max_redirects: int = 5
    max_body: int = 8 * 1024 * 1024
    cookies: dict = field(default_factory=dict)


@dataclass
class HttpResponse:
    request: HttpRequest
    final_url: str
    status: int
    headers: dict
    body: bytes
    elapsed_ms: float
    evidence_id: int
    truncated: bool = False
    redirect_chain: list = field(default_factory=list)

    @property
    def text(self) -> str:
        content_type = self.headers.get("Content-Type", self.headers.get("content-type", ""))
        encoding = "utf-8"
        if "charset=" in content_type:
            encoding = content_type.split("charset=", 1)[1].split(";", 1)[0].strip()
        try:
            return self.body.decode(encoding, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


class ResearchHttpClient:
    def __init__(
        self, graph: KnowledgeGraph, scope: ScopeGate, store: ArtifactStore,
        governor: Optional[NoiseGovernor] = None,
        default_headers: Optional[dict] = None,
        method_allowed=None,
        health_monitor=None,
    ):
        if not scope.enforcing:
            raise ValueError("HTTP research requires a positive scope")
        self.graph = graph
        self.scope = scope
        self.recorder = EvidenceRecorder(graph, store)
        self.governor = governor or NoiseGovernor()
        self.default_headers = dict(default_headers or {})
        self.method_allowed = method_allowed or (lambda method: True)
        self.health_monitor = health_monitor

    def _check(self, url: str) -> None:
        bad = self.scope.check_targets([url])
        if bad:
            raise ScopeViolation("HTTP target outside approved scope: " + ", ".join(bad))

    def request(self, spec: HttpRequest, agent_id: str = "", task_id: str = "") -> HttpResponse:
        method = spec.method.upper().strip()
        if not method or any(c in method for c in " \r\n"):
            raise ValueError("invalid HTTP method")
        if not self.method_allowed(method):
            raise ScopeViolation(f"HTTP method {method} is prohibited by the engagement profile")
        current = HttpRequest(
            method=method, url=spec.url, headers=dict(spec.headers),
            body=spec.body.encode() if isinstance(spec.body, str) else bytes(spec.body or b""),
            timeout=spec.timeout, follow_redirects=spec.follow_redirects,
            max_redirects=spec.max_redirects, max_body=spec.max_body,
            cookies=dict(spec.cookies),
        )
        chain = []
        for redirect_number in range(spec.max_redirects + 1):
            self._check(current.url)
            if self.health_monitor is not None:
                allowed, reason = self.health_monitor.check_allowed(current.url)
                if not allowed:
                    raise HttpResearchError(f"host health pause: {reason} ({current.url})")
            self.governor.wait(current.url)
            session = requests.Session()
            session.cookies.update(current.cookies)
            prepared = session.prepare_request(requests.Request(
                method=current.method, url=current.url,
                headers={
                    "User-Agent": "rek-research/0.3",
                    **self.default_headers, **current.headers,
                },
                data=current.body or None,
            ))
            started = time.monotonic()
            try:
                raw = session.send(
                    prepared, timeout=(5, spec.timeout), allow_redirects=False, stream=True,
                )
                chunks = bytearray()
                truncated = False
                for chunk in raw.iter_content(32 * 1024):
                    if not chunk:
                        continue
                    if len(chunks) + len(chunk) > spec.max_body:
                        chunks.extend(chunk[:spec.max_body - len(chunks)])
                        truncated = True
                        break
                    chunks.extend(chunk)
                elapsed = (time.monotonic() - started) * 1000
            except requests.RequestException as exc:
                if self.health_monitor is not None:
                    self.health_monitor.record(current.url, error=str(exc))
                raise HttpResearchError(f"{current.method} {current.url} failed: {exc}") from exc
            finally:
                try:
                    raw.close()
                except (UnboundLocalError, AttributeError):
                    pass
                session.close()
            if raw.status_code in (429, 503):
                retry_after = raw.headers.get("Retry-After", "5")
                try:
                    delay = float(retry_after)
                except ValueError:
                    delay = 5
                self.governor.backoff(current.url, delay)
            response_headers = dict(raw.headers)
            if self.health_monitor is not None:
                self.health_monitor.record(
                    current.url, status=raw.status_code, headers=response_headers,
                    body_text=bytes(chunks[:12000]).decode("utf-8", "replace"),
                )
            evidence_id = self.recorder.record_http(
                method=current.method, url=current.url,
                request_headers=dict(prepared.headers), request_body=current.body,
                status=raw.status_code, final_url=raw.url,
                response_headers=response_headers, response_body=bytes(chunks),
                elapsed_ms=elapsed, agent_id=agent_id, task_id=task_id,
            )
            chain.append({
                "url": raw.url, "status": raw.status_code, "evidence_id": evidence_id,
            })
            location = response_headers.get("Location", response_headers.get("location"))
            is_redirect = raw.status_code in (301, 302, 303, 307, 308) and location
            if not spec.follow_redirects or not is_redirect:
                return HttpResponse(
                    request=current, final_url=raw.url, status=raw.status_code,
                    headers=response_headers, body=bytes(chunks), elapsed_ms=elapsed,
                    evidence_id=evidence_id, truncated=truncated,
                    redirect_chain=chain[:-1],
                )
            if redirect_number >= spec.max_redirects:
                raise HttpResearchError("redirect limit reached")
            next_url = urljoin(raw.url, location)
            self._check(next_url)
            next_method = "GET" if raw.status_code == 303 else current.method
            next_body = b"" if raw.status_code == 303 else current.body
            next_headers = dict(current.headers)
            if raw.status_code == 303:
                next_headers.pop("Content-Length", None)
                next_headers.pop("Content-Type", None)
            current = HttpRequest(
                method=next_method, url=next_url, headers=next_headers, body=next_body,
                timeout=spec.timeout, follow_redirects=True,
                max_redirects=spec.max_redirects, max_body=spec.max_body,
                cookies=dict(session.cookies),
            )
        raise HttpResearchError("redirect limit reached")

    def replay(self, exchange_id: int, agent_id: str = "operator-replay", task_id: str = "") -> HttpResponse:
        value = self.recorder.replay_request(exchange_id)
        spec = HttpRequest(
            method=value["method"], url=value["url"], headers=value.get("headers", {}),
            body=value.get("body", b""), follow_redirects=False,
        )
        return self.request(spec, agent_id=agent_id, task_id=task_id)
