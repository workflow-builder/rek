"""Read-only CVE/OSV advisory enrichment for fingerprinted library versions.

Advisory matches are *leads only*: they are based on component version strings
observed in banners or package paths and are never vulnerability claims. Nothing
from the target (URLs, cookies, tokens, page content) is ever sent to advisory
APIs; only public package names and version strings leave the process.
"""
from __future__ import annotations

import json
import re
import threading
from typing import Optional

import requests

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"

_LOCK = threading.Lock()
_BATCH_CACHE: dict[tuple[str, str, str], list[str]] = {}
_DETAIL_CACHE: dict[str, dict] = {}

# Banner patterns -> npm package name. Only explicit semantic versions count;
# query-string cache busters like ?v=574 or ?v=1199 are never treated as versions.
_BANNER_PATTERNS = [
    (re.compile(r"jQuery\s+Migrate\s+v(\d+\.\d+(?:\.\d+)?)", re.I), "jquery-migrate"),
    (re.compile(r"jQuery\s+v(\d+\.\d+(?:\.\d+)?)", re.I), "jquery"),
    (re.compile(r"Bootstrap\s+v(\d+\.\d+(?:\.\d+)?)", re.I), "bootstrap"),
    (re.compile(r"\bLodash\b[^\n]{0,20}\bv(\d+\.\d+\.\d+)\b", re.I), "lodash"),
    (re.compile(r"\bMoment(?:\.js)?\s+v?(\d+\.\d+\.\d+)\b", re.I), "moment"),
    (re.compile(r"\baxios\s+v?(\d+\.\d+\.\d+)\b", re.I), "axios"),
]

# Filename / CDN path versions such as jquery-2.2.4.min.js or /bootstrap@3.4.1/
_FILENAME_PATTERNS = [
    (re.compile(r"(?:^|/)jquery-(\d+\.\d+\.\d+)(?:\.min|\.slim)?\.js", re.I), "jquery"),
    (re.compile(r"(?:^|/)jquery-migrate-(\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), "jquery-migrate"),
    (re.compile(r"(?:^|/)bootstrap(?:\.bundle)?(?:\.min)?-(\d+\.\d+\.\d+)\.js", re.I), "bootstrap"),
    (re.compile(r"(?:^|/)angular(?:\.min)?-(\d+\.\d+\.\d+)\.js", re.I), "angular"),
    (re.compile(r"(?:^|/)lodash-(\d+\.\d+\.\d+)\.js", re.I), "lodash"),
    (re.compile(r"(?:^|/)moment(?:\.min)?-(\d+\.\d+\.\d+)\.js", re.I), "moment"),
    (re.compile(r"/(jquery|bootstrap|lodash|moment|axios|vue)@(\d+\.\d+\.\d+)/", re.I), None),
]


def extract_components(script_url: str, text: str = "") -> list[tuple[str, str]]:
    """Extract (npm_name, version) pairs from verified banners or explicit filenames."""
    found: set[tuple[str, str]] = set()
    sample = (text or "")[:120_000]
    for pattern, name in _BANNER_PATTERNS:
        for match in pattern.finditer(sample):
            found.add((name, match.group(1)))
    for pattern, name in _FILENAME_PATTERNS:
        for match in pattern.finditer(script_url or ""):
            if name is None:
                found.add((match.group(1).lower(), match.group(2)))
            else:
                found.add((name, match.group(1)))
    return sorted(found)


def _query_osv_batch(packages: list[tuple[str, str, str]], timeout: float = 15.0) -> list[list[str]]:
    payload = {
        "queries": [
            {"package": {"name": name, "ecosystem": eco}, "version": version}
            for name, eco, version in packages
        ]
    }
    response = requests.post(OSV_BATCH_URL, json=payload, timeout=timeout)
    response.raise_for_status()
    results = response.json().get("results", [])
    out: list[list[str]] = []
    for index in range(len(packages)):
        vulns = (results[index] if index < len(results) and isinstance(results[index], dict) else {}).get("vulns", [])
        out.append(sorted({str(v.get("id")) for v in (vulns or []) if isinstance(v, dict) and v.get("id")}))
    return out


def lookup_advisories(
    components: list[tuple[str, str]], ecosystem: str = "npm",
    max_details: int = 16, timeout: float = 15.0,
) -> tuple[list[dict], list[str]]:
    """Return (advisory lead dicts, non-fatal error strings). Never raises."""
    unique = sorted({(str(n).strip().lower(), str(v).strip()) for n, v in components if n and v})
    leads: dict[str, dict] = {}
    errors: list[str] = []

    pending = []
    pending_keys: list[tuple[str, str, str]] = []
    for name, version in unique:
        key = (ecosystem, name, version)
        with _LOCK:
            cached = _BATCH_CACHE.get(key)
        if cached is None:
            pending.append((name, ecosystem, version))
            pending_keys.append(key)
        else:
            for vuln_id in cached:
                leads.setdefault(vuln_id, {"id": vuln_id, "packages": set()})["packages"].add(f"{name}@{version}")

    try:
        if pending:
            ids_lists = _query_osv_batch(pending[:80], timeout=timeout)
            for key, vuln_ids in zip(pending_keys, ids_lists):
                with _LOCK:
                    _BATCH_CACHE[key] = vuln_ids
                _, name, version = key
                for vuln_id in vuln_ids:
                    leads.setdefault(vuln_id, {"id": vuln_id, "packages": set()})["packages"].add(f"{name}@{version}")
    except Exception as exc:  # noqa: BLE001 - advisory outages never break research
        errors.append(f"OSV batch query failed: {type(exc).__name__}: {exc}")

    ordered_ids = sorted(leads, key=lambda vid: (not vid.startswith("GHSA-"), vid))
    for vuln_id in ordered_ids[:max_details]:
        with _LOCK:
            detail = _DETAIL_CACHE.get(vuln_id)
        if detail is None:
            try:
                response = requests.get(OSV_VULN_URL + vuln_id, timeout=min(timeout, 12.0))
                response.raise_for_status()
                raw = response.json()
                fixed = []
                for affected in raw.get("affected", []) or []:
                    for rng in affected.get("ranges", []) or []:
                        for event in rng.get("events", []) or []:
                            if event.get("fixed"):
                                fixed.append(str(event["fixed"]))
                detail = {
                    "summary": str(raw.get("summary", ""))[:240],
                    "aliases": [str(a) for a in raw.get("aliases", [])[:6]],
                    "fixed": sorted(set(fixed))[:5],
                    "url": f"https://osv.dev/vulnerability/{vuln_id}",
                }
                with _LOCK:
                    _DETAIL_CACHE[vuln_id] = detail
            except Exception as exc:  # noqa: BLE001
                errors.append(f"OSV detail {vuln_id} failed: {type(exc).__name__}")
                detail = {}

    out = []
    for vuln_id in ordered_ids[:max_details]:
        with _LOCK:
            detail = dict(_DETAIL_CACHE.get(vuln_id, {}))
        entry = leads[vuln_id]
        out.append({
            "id": vuln_id,
            "aliases": detail.get("aliases", []),
            "summary": detail.get("summary", ""),
            "fixed": detail.get("fixed", []),
            "url": detail.get("url", f"https://osv.dev/vulnerability/{vuln_id}"),
            "packages": sorted(entry["packages"]),
            "verified_in_context": False,
        })
    # Also surface IDs from cache that fell outside detail-fetch top slice, without extra requests.
    for vuln_id in ordered_ids[max_details:]:
        entry = leads[vuln_id]
        out.append({
            "id": vuln_id, "aliases": [], "summary": "", "fixed": [],
            "url": f"https://osv.dev/vulnerability/{vuln_id}",
            "packages": sorted(entry["packages"]), "verified_in_context": False,
        })
    return out, errors
