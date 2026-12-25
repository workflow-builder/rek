"""Look up published fix metadata for explicitly linked, existing tickets."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.client import HTTPSConnection
import json
import re

MAX_REFRESH = 32
GHSA = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")
LEVELS = ("low", "medium", "high", "critical")


def clean(value, what):
    if (not isinstance(value, str) or not value or value != value.strip()
            or not value.isprintable() or len(value) > 200):
        raise ValueError(f"Invalid {what}.")
    return value


def links_for(context, workspace):
    if not isinstance(context, dict) or set(context) != {"impact", "advisories"}:
        raise ValueError("Context requires impact and advisories maps.")
    areas = {i["area"] for i in workspace["issues"]}
    ids = {i["id"] for i in workspace["issues"]}
    impact, links = context["impact"], context["advisories"]
    if not isinstance(impact, dict) or not isinstance(links, dict):
        raise ValueError("Expected impact and advisories maps.")
    for area, level in impact.items():
        if area not in areas or level not in ("standard", "important", "essential"):
            raise ValueError("Invalid area or impact tier.")
    for issue, link in links.items():
        if (issue not in ids or not isinstance(link, dict)
                or set(link) != {"id", "ecosystem", "package"}
                or not GHSA.fullmatch(clean(link["id"], "advisory ID"))):
            raise ValueError("Each link needs a known issue, GHSA ID, ecosystem and package.")
        clean(link["ecosystem"], "ecosystem")
        clean(link["package"], "package")
    return links


def timestamp(value):
    stamp = datetime.fromisoformat(clean(value, "date").replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("An advisory timestamp requires a timezone.")
    return stamp.astimezone(timezone.utc)


def normalize(raw, expected):
    """Retain only dates, disposition, rating and publisher-supplied fix records."""
    if not isinstance(raw, dict) or raw.get("ghsa_id") != expected:
        raise ValueError("Unexpected advisory ID.")
    severity = raw.get("severity")
    if severity not in LEVELS + ("moderate", "unknown"):
        raise ValueError("Unexpected advisory severity.")
    patches = raw.get("vulnerabilities")
    if not isinstance(patches, list) or len(patches) > 500:
        raise ValueError("Expected an advisory package list.")
    entries = []
    for entry in patches:
        if not isinstance(entry, dict) or not isinstance(entry.get("package"), dict):
            raise ValueError("Invalid package record.")
        pkg = entry["package"]
        version = entry.get("first_patched_version")
        if version is not None:
            clean(version, "first patched version")
        entries.append([clean(pkg.get("ecosystem"), "ecosystem"),
                        clean(pkg.get("name"), "package"), version])
    return {
        "id": expected, "updated": timestamp(raw.get("updated_at")).isoformat(),
        "severity": "medium" if severity == "moderate" else severity,
        "withdrawn": raw.get("withdrawn_at") is not None,
        "reviewed": raw.get("type") == "reviewed",
        "packages": entries,
    }


def fetch(ghsa):
    if not GHSA.fullmatch(ghsa):
        raise ValueError("Invalid advisory ID.")
    # HTTPSConnection never follows redirects. Only a public ID leaves the machine.
    conn = HTTPSConnection("api.github.com", timeout=8)
    try:
        conn.request("GET", "/advisories/" + ghsa, headers={
            "User-Agent": "REK-maintainer-review", "Accept": "application/vnd.github+json"
        })
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"{ghsa} lookup returned HTTP {response.status}.")
        body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            raise ValueError("Oversize advisory.")
        return normalize(json.loads(body.decode("utf-8")), ghsa)
    finally:
        conn.close()


def update_cache(previous, links, supplied=None, refresh=False, lookup=fetch):
    ids = {link["id"] for link in links.values()}
    cache = {key: record for key, record in previous.items() if key in ids}
    if refresh:
        if not 1 <= len(ids) <= MAX_REFRESH:
            raise ValueError(f"Refresh requires 1–{MAX_REFRESH} distinct linked IDs.")
        with ThreadPoolExecutor(max_workers=4) as pool:
            records = list(pool.map(lookup, sorted(ids)))
    elif supplied is not None:
        if not isinstance(supplied, list) or not supplied:
            raise ValueError("Supply an array of GitHub advisory records.")
        records = []
        for raw in supplied:
            key = raw.get("ghsa_id") if isinstance(raw, dict) else None
            if not isinstance(key, str) or key not in ids:
                raise ValueError("Unlinked advisory.")
            records.append(normalize(raw, key))
    else:
        return cache
    if len({r["id"] for r in records}) != len(records):
        raise ValueError("Duplicate advisory.")
    for record in records:
        old = cache.get(record["id"])
        if old and record["updated"] < old["updated"]:
            raise ValueError("Refusing an older advisory snapshot.")
        cache[record["id"]] = {
            **record, "source": "GitHub" if refresh else "local file",
        }
    return cache


def guidance(link, cache):
    ghsa = link["id"]
    record = cache.get(ghsa)
    info = {**link, "url": "https://github.com/advisories/" + ghsa}
    if record is None:
        return {**info, "hold": "No advisory metadata. Import the publisher record or refresh."}
    info.update({k: record[k] for k in ("source", "updated", "severity")})
    if record["withdrawn"] or not record["reviewed"]:
        return {**info, "hold": "Advisory withdrawn or unreviewed. Confirm the vendor guidance."}
    matches = {v for ecosystem, package, v in record["packages"]
               if (ecosystem, package) == (link["ecosystem"], link["package"])}
    if len(matches) != 1 or None in matches:
        return {**info, "hold": "No single matching fix version. Confirm the supported release line."}
    return {**info, "first_patched": matches.pop()}
