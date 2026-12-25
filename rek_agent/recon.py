"""Executable web reconnaissance and JavaScript analysis."""
from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import List, Optional
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit

from .graph import KnowledgeGraph
from .http_client import HttpRequest, ResearchHttpClient


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.scripts = []
        self.forms = []
        self._title = []
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "script" and values.get("src"):
            self.scripts.append(values["src"])
        elif tag == "form":
            self.forms.append({
                "action": values.get("action", ""), "method": values.get("method", "GET").upper(),
            })
        elif tag in {"input", "textarea", "select"} and values.get("name"):
            if self.forms:
                self.forms[-1].setdefault("parameters", []).append(values["name"])
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self._title.append(data)

    @property
    def title(self):
        return "".join(self._title).strip()[:300]


@dataclass
class PageRecord:
    url: str
    status: int
    title: str
    evidence_id: int
    links: List[str] = field(default_factory=list)
    scripts: List[str] = field(default_factory=list)
    forms: List[dict] = field(default_factory=list)
    asset_id: Optional[int] = None
    technologies: List[str] = field(default_factory=list)


@dataclass
class ReconResult:
    pages: List[PageRecord]
    scripts: List[str]
    endpoints: List[str]
    candidates: List[int]


SECRET_PATTERNS = [
    re.compile(r"\bsk_live_[a-zA-Z0-9_-]{8,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b"),
]
ENDPOINT_PATTERN = re.compile(r"[\"'](/(?:api|v\d+|vuln|secure)/[^\"'\s<>]{1,300})[\"']")
BROAD_ENDPOINT_PATTERN = re.compile(r"[\"'](/[A-Za-z0-9_./?&=%:+{},$-]{1,300})[\"']")
ABSOLUTE_URL_PATTERN = re.compile(r"[\"'](https?://[^\"'\s<>]{3,500})[\"']")
ENDPOINT_HINTS = re.compile(
    r"api|auth|user|member|order|payment|profile|session|token|reward|loyalty|"
    r"blw|lps|wps|mvs|optin|statusmatch|promo|offer|integration|redirect|"
    r"secure|vuln|search|config|health|personalization|membership|recipient",
    re.I,
)
SKIP_EXTENSIONS = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|woff2?|ttf|ico|zip|gz|mp4|mp3|css)(?:$|\?)", re.I)


class ReconEngine:
    def __init__(self, graph: KnowledgeGraph, http: ResearchHttpClient):
        self.graph = graph
        self.http = http

    @staticmethod
    def _normalize(url: str) -> str:
        return urldefrag(url)[0]

    def _scoped(self, url: str) -> bool:
        return not self.http.scope.check_targets([url])

    def crawl(
        self, start_url: str, max_pages: int = 40, max_depth: int = 3,
        agent_id: str = "recon", task_id: str = "recon",
    ) -> ReconResult:
        start_url = self._normalize(start_url)
        root_host = urlsplit(start_url).hostname or start_url
        root_type = "root_domain" if not root_host.replace(".", "").isdigit() else "ip"
        root_id = self.graph.add_asset(root_type, root_host, {"source": "recon"})
        app_id = self.graph.add_asset("app", start_url, {"source": "crawler"}, parent_id=root_id)
        queue = deque([(start_url, 0)])
        app_technologies = set()
        seen = set()
        pages = []
        scripts = set()
        endpoints = set()
        candidates = []
        while queue and len(pages) < max_pages:
            url, depth = queue.popleft()
            if url in seen or depth > max_depth or SKIP_EXTENSIONS.search(url):
                continue
            seen.add(url)
            try:
                response = self.http.request(
                    HttpRequest("GET", url, follow_redirects=False), agent_id=agent_id, task_id=task_id,
                )
            except Exception as exc:
                self.graph.add_fact(
                    f"Crawl request unavailable for {url}: {exc}", source="crawler",
                    asset_id=app_id, agent_id=agent_id, task_id=task_id,
                )
                continue
            endpoints.add(response.final_url)
            from .technology import fingerprint
            technologies = fingerprint(response.headers, response.text, response.final_url)
            app_technologies.update(technologies)
            endpoint_id = self.graph.add_asset(
                "endpoint", response.final_url,
                {"status": response.status, "method": "GET", "technologies": technologies}, parent_id=app_id,
            )
            content_type = response.headers.get("Content-Type", response.headers.get("content-type", ""))
            title = ""
            links, forms = [], []
            if "html" in content_type.lower() or response.body.lstrip().lower().startswith(b"<!doctype"):
                parser = PageParser()
                parser.feed(response.text)
                title = parser.title
                links = [urljoin(response.final_url, link) for link in parser.links]
                forms = [
                    {**form, "action": urljoin(response.final_url, form["action"])}
                    for form in parser.forms
                ]
                for script in parser.scripts:
                    scripts.add(urljoin(response.final_url, script))
                for form in forms:
                    form_id = self.graph.add_asset(
                        "endpoint", form["action"],
                        {"method": form["method"], "parameters": form.get("parameters", [])},
                        parent_id=app_id,
                    )
                    form["asset_id"] = form_id
                    endpoints.add(form["action"])
            page = PageRecord(
                response.final_url, response.status, title, response.evidence_id,
                links=links, scripts=list(scripts), forms=forms, asset_id=endpoint_id,
                technologies=technologies,
            )
            pages.append(page)
            self.graph.add_fact(
                f"HTTP {response.status} {response.final_url} title={title!r} evidence={response.evidence_id}",
                source="crawler", asset_id=endpoint_id, agent_id=agent_id, task_id=task_id,
            )
            location = response.headers.get("Location", response.headers.get("location"))
            if response.status in (301, 302, 303, 307, 308) and location:
                links.append(urljoin(response.final_url, location))
            if depth < max_depth:
                for link in links:
                    normalized = self._normalize(link)
                    if self._scoped(normalized) and normalized not in seen:
                        queue.append((normalized, depth + 1))
            if "javascript" in content_type.lower() or response.final_url.endswith(".js"):
                scripts.add(response.final_url)
            self._extract_js_endpoints(response.text, response.final_url, app_id, endpoints)
        script_findings = []
        for script in sorted(scripts):
            if self._scoped(script):
                try:
                    script_findings.extend(self.analyze_javascript(script, app_id, agent_id, task_id))
                except Exception as exc:
                    self.graph.add_fact(
                        f"JavaScript analysis unavailable for {script}: {exc}", source="javascript-analysis",
                        asset_id=app_id, agent_id=agent_id, task_id=task_id,
                    )
        candidates.extend(script_findings)
        schema_url = urljoin(start_url, "/api/schema")
        if app_technologies:
            self.graph.add_asset("app", start_url, {"source": "crawler", "technologies": sorted(app_technologies)})
            self.graph.add_fact(
                f"Technology fingerprints for {start_url}: {', '.join(sorted(app_technologies))}",
                source="technology-fingerprint", asset_id=app_id, agent_id=agent_id, task_id=task_id,
            )
        if self._scoped(schema_url) and schema_url not in seen:
            try:
                endpoints.update(self.parse_schema(schema_url, app_id, agent_id, task_id))
            except Exception as exc:
                self.graph.add_fact(
                    f"Schema discovery unavailable: {exc}", source="api-recon",
                    asset_id=app_id, agent_id=agent_id, task_id=task_id,
                )
        return ReconResult(pages, sorted(scripts), sorted(endpoints), candidates)

    def _extract_js_endpoints(self, text: str, base_url: str, app_id: int, endpoints: set) -> None:
        candidates = {match.group(1) for match in ENDPOINT_PATTERN.finditer(text or "")}
        candidates.update(
            match.group(1) for match in BROAD_ENDPOINT_PATTERN.finditer(text or "")
            if ENDPOINT_HINTS.search(match.group(1))
        )
        candidates.update(
            match.group(1) for match in ABSOLUTE_URL_PATTERN.finditer(text or "")
            if ENDPOINT_HINTS.search(urlsplit(match.group(1)).path)
        )
        observed = []
        for value in candidates:
            endpoint = urljoin(base_url, value)
            if not self._scoped(endpoint) or SKIP_EXTENSIONS.search(endpoint):
                continue
            endpoints.add(endpoint)
            index = (text or "").find(value)
            window = (text or "")[max(0, index - 400):index + len(value) + 400] if index >= 0 else ""
            methods = {
                match.group(1).upper()
                for match in re.finditer(r"(?i)method\s*:\s*[\"'](get|post|put|patch|delete|options|head)[\"']", window)
            }
            if "fetch(" in window and not methods:
                methods.add("GET")
            base_host = urlsplit(base_url).hostname
            endpoint_host = urlsplit(endpoint).hostname
            parent_id = app_id
            source = "javascript"
            if endpoint_host and endpoint_host != base_host:
                service_origin = f"{urlsplit(endpoint).scheme}://{urlsplit(endpoint).netloc}"
                parent_id = self.graph.add_asset(
                    "service", service_origin, {"source": "javascript-service"}, parent_id=app_id,
                )
                source = "javascript-service"
            query_parameters = sorted({key for key, _ in parse_qsl(urlsplit(endpoint).query, keep_blank_values=True)})
            asset_id = self.graph.add_asset(
                "endpoint", endpoint,
                {
                    "source": source, "methods": sorted(methods),
                    "parameters": query_parameters, "service_host": endpoint_host,
                },
                parent_id=parent_id,
            )
            observed.append({
                "asset_id": asset_id, "url": endpoint, "methods": sorted(methods),
                "parameters": query_parameters, "source": source,
            })
        return observed

    def analyze_javascript(self, url: str, app_id: Optional[int], agent_id: str, task_id: str) -> List[int]:
        response = self.http.request(HttpRequest("GET", url), agent_id=agent_id, task_id=task_id)
        self._extract_js_endpoints(response.text, url, app_id, set())
        findings = []
        for line in response.text.splitlines():
            for pattern in SECRET_PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                evidence = match.group(0)
                title = "Potential credential exposed in client-side JavaScript"
                detail = (
                    "A credential-shaped value is embedded in a public script. Do not use it; "
                    "verify ownership, purpose and exposure manually."
                )
                findings.append(self.graph.add_finding(
                    title=title, severity="high", detail=detail, evidence=evidence,
                    evidence_id=response.evidence_id, asset_id=app_id,
                    agent_id=agent_id, task_id=task_id,
                ))
        return findings

    def parse_schema(self, url: str, app_id: int, agent_id: str, task_id: str) -> set:
        response = self.http.request(HttpRequest("GET", url), agent_id=agent_id, task_id=task_id)
        if response.status >= 400:
            raise ValueError(f"schema returned HTTP {response.status}")
        document = json.loads(response.text)
        paths = document.get("paths", {})
        if not isinstance(paths, dict):
            raise ValueError("schema paths are not an object")
        endpoints = set()
        for path, methods in paths.items():
            if not isinstance(path, str) or not isinstance(methods, dict):
                continue
            endpoint = urljoin(response.final_url, path)
            if not self._scoped(endpoint):
                continue
            for method in methods:
                if method.upper() not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
                    continue
                endpoints.add(endpoint)
                self.graph.add_asset(
                    "endpoint", endpoint, {"method": method.upper(), "methods": [method.upper()], "source": "openapi"},
                    parent_id=app_id,
                )
        return endpoints
