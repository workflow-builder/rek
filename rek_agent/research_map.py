"""Build a deduplicated application/service model for research planning.

This layer separates observed application structure from generated experiment
URLs. It proposes falsifiable research questions, never vulnerability claims or
mass endpoint/parameter checklists.
"""
from __future__ import annotations

import re
from collections import defaultdict
from urllib.parse import parse_qsl, urlsplit

from .graph import KnowledgeGraph

CANARY_VALUES = re.compile(
    r"(?:rek(?:%3C|<)xss|rek-baseline|rek-validation|rek%3Cxss|"
    r"rek\.invalid|rek-nonexistent|rek-research)", re.I,
)
DYNAMIC_PATH = re.compile(r"/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{24,})(?=/|$)", re.I)
STATIC_PATH = re.compile(r"\.(?:js|css|png|jpe?g|svg|webp|woff2?|ttf|ico|map)(?:$|\?)", re.I)
REDIRECT_PARAMETERS = {
    "next", "url", "redirect", "redirecturl", "return", "returnurl", "continue",
    "destination", "target", "partnerredirecturl", "callback", "return_to",
}
OBJECT_HINTS = re.compile(
    r"(?:users?|orders?|memberships?|accounts?|profiles?|transactions?|receipts?|"
    r"payment|recipient|tenant|personalization)(?:/|$|\?)", re.I,
)
INPUT_HINTS = re.compile(r"(?:search|query|order|sort|letter|filter|redirect|return|next|url)", re.I)
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


def experiment_url(url: str) -> bool:
    """Exclude generated payloads and their responses from future research state."""
    if CANARY_VALUES.search(url):
        return True
    query = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    return any(value in {"'", "''", "rek-baseline"} for _, value in query)


def origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def route_template(url: str) -> str:
    parts = urlsplit(url)
    path = DYNAMIC_PATH.sub("/{id}", parts.path or "/")
    keys = sorted({key for key, _ in parse_qsl(parts.query, keep_blank_values=True)})
    return path + ("?" + ",".join(keys) if keys else "")


def parameters(url: str) -> set[str]:
    return {key.lower() for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}


def research_value(url: str, methods: list[str] | None = None) -> int:
    low = url.lower()
    methods = methods or []
    value = 0
    for needle, weight in (
        ("transaction", 42), ("order", 36), ("membership", 34), ("profile", 32),
        ("user", 28), ("account", 28), ("auth", 24), ("redirect", 24),
        ("service", 20), ("api", 18), ("config", 14), ("public", 10),
    ):
        if needle in low:
            value += weight
    for parameter in parameters(url):
        if parameter in REDIRECT_PARAMETERS:
            value += 24
        elif INPUT_HINTS.search(parameter):
            value += 8
    if OBJECT_HINTS.search(urlsplit(url).path):
        value += 20
    if any(method.upper() in STATE_CHANGING for method in methods):
        value -= 35
    if STATIC_PATH.search(low) or "recaptcha" in low or "__cf_chl" in low:
        value -= 100
    if "/banner/" in low or "/panel/" in low:
        value -= 30
    if experiment_url(url):
        value -= 200
    return value


class ServiceMapper:
    def __init__(self, graph: KnowledgeGraph):
        self.graph = graph

    def build(self) -> dict:
        grouped = defaultdict(list)
        for asset in self.graph.list_assets():
            if asset["type"] not in {"app", "endpoint", "service"}:
                continue
            url = asset["value"]
            if not url.startswith(("http://", "https://")) or experiment_url(url):
                continue
            base = origin(url)
            if not base:
                continue
            grouped[base].append(asset)

        services = []
        hypotheses = []
        seen_questions = set()
        for base, assets in grouped.items():
            deduped = {}
            service_technologies = set()
            for asset in assets:
                data = asset.get("data") or {}
                if isinstance(data, str):
                    import json
                    try:
                        data = json.loads(data)
                    except ValueError:
                        data = {}
                service_technologies.update(data.get("technologies", []))
                methods = data.get("methods") or ([data["method"]] if data.get("method") else [])
                if isinstance(methods, str):
                    methods = [methods]
                item = {
                    "asset_id": asset["id"], "type": asset["type"], "url": asset["value"],
                    "route": route_template(asset["value"]), "methods": methods,
                    "source": data.get("source", asset["type"]),
                    "parameters": sorted(parameters(asset["value"])),
                    "value": research_value(asset["value"], methods),
                }
                key = (item["route"], tuple(sorted(method.upper() for method in methods)))
                previous = deduped.get(key)
                if previous is None or item["value"] > previous["value"]:
                    deduped[key] = item
            endpoints = sorted(deduped.values(), key=lambda item: item["value"], reverse=True)
            service = {
                "origin": base, "asset_count": len(assets),
                "route_count": len(endpoints), "endpoints": endpoints[:20],
                "technologies": sorted(service_technologies),
            }
            services.append(service)
            for endpoint in endpoints[:12]:
                url = endpoint["url"]
                low = url.lower()
                methods = {method.upper() for method in endpoint["methods"]}
                if methods & STATE_CHANGING:
                    continue
                params = set(endpoint["parameters"])
                question = None
                kind = None
                if params & REDIRECT_PARAMETERS:
                    parameter = sorted(params & REDIRECT_PARAMETERS)[0]
                    kind = "redirect-boundary"
                    question = (
                        f"Determine whether {parameter} on {url} can select an external redirect destination; "
                        "compare an inert external .invalid value with a same-origin control and do not follow third parties."
                    )
                elif OBJECT_HINTS.search(urlsplit(url).path):
                    kind = "authorization-boundary"
                    question = (
                        f"Map the authentication and object-ownership boundary for {url}. Use only unauthenticated "
                        "or explicitly owned contexts, compare denial with any public response, and stop on unrelated user data."
                    )
                elif any(hint in low for hint in ("source.map", "/public/", "authconfig", "/config")):
                    kind = "information-boundary"
                    question = (
                        f"Classify the fields exposed by {url}; distinguish public application configuration from "
                        "credentials, private tenant data, or other sensitive content without using any discovered secret."
                    )
                elif params and any(INPUT_HINTS.search(parameter) for parameter in params):
                    kind = "input-semantics"
                    question = (
                        f"Understand how {url} uses its observed parameters before testing. Compare sorting, routing, "
                        "encoding and error behavior with controls; do not assume reflection alone is a vulnerability."
                    )
                if question and question not in seen_questions:
                    seen_questions.add(question)
                    hypotheses.append({
                        "statement": question, "kind": kind, "asset_id": endpoint["asset_id"],
                        "url": url, "service": base, "research_value": endpoint["value"],
                    })
        services.sort(key=lambda item: max((endpoint["value"] for endpoint in item["endpoints"]), default=0), reverse=True)
        hypotheses.sort(key=lambda item: item["research_value"], reverse=True)
        from .technology import guidance
        all_technologies = sorted({tech for service in services for tech in service["technologies"]})
        return {
            "services": services,
            "hypotheses": hypotheses[:40],
            "technologies": all_technologies,
            "technology_guidance": guidance(all_technologies),
            "generated_urls_excluded": True,
            "state_changing_routes_excluded": True,
        }
