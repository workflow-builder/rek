"""Bounded ingestion and search of operator-approved research context."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlsplit

from .graph import KnowledgeGraph
from .safety import ScopeGate, hostname, wrap_untrusted

SOURCE_EXTENSIONS = {
    ".js", ".jsx", ".ts", ".tsx", ".json", ".yaml", ".yml", ".py", ".go", ".rs",
    ".java", ".kt", ".xml", ".html", ".md", ".graphql", ".gql", ".sql", ".sh",
}
SKIP_DIRECTORIES = {".git", "node_modules", "vendor", "dist", "build", "target", "__pycache__", ".venv"}
SECRET_FILENAMES = re.compile(r"(?:^|/)(?:\.env(?:\..*)?|id_rsa|id_dsa|credentials(?:\..*)?|secrets?(?:\..*)?|[^/]+\.(?:pem|key|p12|pfx|keystore))$", re.I)
SECRET_QUOTED = re.compile(
    r"(?i)((?:authorization|cookie|api[_-]?key|secret|password|token)\s*[:=]\s*['\"])([^'\"]+)(['\"])"
)
SECRET_UNQUOTED = re.compile(
    r"(?i)((?:authorization|cookie|api[_-]?key|secret|password|token)\s*[:=]\s*)([^,\s}\n]+)"
)


def _redact_source(line: str) -> str:
    line = SECRET_QUOTED.sub(lambda match: match.group(1) + "<redacted>" + match.group(3), line)
    return SECRET_UNQUOTED.sub(lambda match: match.group(1) + "<redacted>", line)


class ResearchContext:
    def __init__(self, profile, graph: KnowledgeGraph, scope: ScopeGate, http=None):
        self.profile = profile
        self.graph = graph
        self.scope = scope
        self.http = http
        self._files: Optional[list[Path]] = None
        self._roots: list[Path] = []
        self._ingested = False

    def ingest(self, agent_id: str = "context-loader", task_id: str = "context-ingestion") -> dict:
        if self._ingested:
            return self.status()
        self._ingested = True
        schema_count = 0
        for url in self.profile.source.get("api_schemas", []):
            if self.http is None or self.scope.check_targets([url]):
                continue
            try:
                from .recon import ReconEngine
                origin = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
                app_id = self.graph.add_asset("service", origin, {"source": "openapi-url"})
                paths = ReconEngine(self.graph, self.http).parse_schema(url, app_id, agent_id, task_id)
                schema_count += len(paths)
            except Exception as exc:
                self.graph.add_fact(
                    f"Approved API schema could not be ingested from {url}: {exc}",
                    source="context-ingestion", agent_id=agent_id, task_id=task_id,
                )
        for value in self.profile.source.get("api_schema_paths", []):
            try:
                schema_count += self._ingest_schema_file(value, agent_id, task_id)
            except Exception as exc:
                self.graph.add_fact(
                    f"Approved local API schema could not be ingested from {value}: {exc}",
                    source="context-ingestion", agent_id=agent_id, task_id=task_id,
                )
        inventory = self._inventory()
        self.graph.add_fact(
            f"Research context ready: {schema_count} API routes and {inventory['files']} bounded source files.",
            source="context-ingestion", agent_id=agent_id, task_id=task_id,
        )
        return {**self.status(), "api_routes": schema_count}

    def _ingest_schema_file(self, value: str, agent_id: str, task_id: str) -> int:
        path = Path(value).expanduser().resolve()
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
            raise ValueError("schema file is missing, linked, or too large")
        document = json.loads(path.read_text(encoding="utf-8"))
        servers = document.get("servers") or []
        base_url = str(servers[0].get("url", "")) if servers and isinstance(servers[0], dict) else ""
        base_url = base_url or str(self.profile.source.get("api_base_url", ""))
        if not base_url.startswith(("http://", "https://")) or self.scope.check_targets([base_url]):
            raise ValueError("a scoped absolute API server URL is required")
        origin = f"{urlsplit(base_url).scheme}://{urlsplit(base_url).netloc}"
        app_id = self.graph.add_asset("service", origin, {"source": "openapi-file"})
        count = 0
        for route, methods in (document.get("paths") or {}).items():
            if not isinstance(route, str) or not isinstance(methods, dict):
                continue
            for method, operation in methods.items():
                if method.upper() not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
                    continue
                url = urljoin(base_url.rstrip("/") + "/", route.lstrip("/"))
                if self.scope.check_targets([url]):
                    continue
                parameters = []
                if isinstance(operation, dict):
                    parameters = [
                        str(item.get("name")) for item in operation.get("parameters", [])
                        if isinstance(item, dict) and item.get("name")
                    ]
                self.graph.add_asset(
                    "endpoint", url,
                    {"source": "openapi-file", "methods": [method.upper()], "parameters": parameters},
                    parent_id=app_id,
                )
                count += 1
        return count

    def _inventory(self) -> dict:
        if self._files is not None:
            return {"files": len(self._files), "repositories": len(self._roots)}
        files = []
        self._roots = []
        for value in self.profile.source_repositories:
            try:
                root = Path(value).expanduser().resolve()
                if root.is_symlink() or not root.is_dir():
                    continue
                self._roots.append(root)
                count = 0
                for path in root.rglob("*"):
                    if count >= 200 or len(files) >= 600:
                        break
                    if any(part in SKIP_DIRECTORIES for part in path.parts):
                        continue
                    if path.is_symlink() or not path.is_file():
                        continue
                    relative = str(path.relative_to(root))
                    if path.suffix.lower() not in SOURCE_EXTENSIONS or SECRET_FILENAMES.search(relative):
                        continue
                    if path.stat().st_size > 1024 * 1024:
                        continue
                    files.append(path)
                    count += 1
            except OSError:
                continue
        self._files = files
        return {"files": len(files), "repositories": len(self._roots)}

    def status(self) -> dict:
        return {**self._inventory(), "schema_urls": len(self.profile.source.get("api_schemas", []))}

    def search(self, query: str, limit: int = 20) -> dict:
        query = (query or "").strip()
        if not 2 <= len(query) <= 200:
            raise ValueError("source search query must be 2-200 characters")
        self._inventory()
        needle = query.casefold()
        results = []
        for path in self._files or []:
            if len(results) >= min(max(1, int(limit)), 50):
                break
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for number, line in enumerate(text.splitlines(), 1):
                if needle not in line.casefold():
                    continue
                root = next((root for root in self._roots if path.is_relative_to(root)), path.parent)
                rendered = _redact_source(line.strip())[:600]
                results.append({
                    "repository": root.name, "path": str(path.relative_to(root)),
                    "line": number, "snippet": rendered,
                })
                if len(results) >= min(max(1, int(limit)), 50):
                    break
        return wrap_untrusted(json.dumps({"query": query, "results": results}, indent=2), "approved-source")
