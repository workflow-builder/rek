"""Fixed-argv nuclei adapter: scoped template scanning turned into evidence.

The bundled (``tools/bin/nuclei``) or PATH ``nuclei`` binary is run with a fixed
argument vector. Targets are filtered through the positive scope gate before the
scan, and every match is re-checked against scope afterwards. Binary output is
untrusted metadata. A missing binary is reported, never fatal, and no arbitrary
template path or destructive flag is ever accepted here.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from .safety import ScopeGate, hostname

_PROJECT_BIN = Path(__file__).resolve().parent.parent / "tools" / "bin"

# Only metadata-oriented severities are requestable. Fuzzing and intrusive
# template categories are never auto-enabled through this adapter.
SEVERITIES = ("info", "low", "medium", "high", "critical")
_TAG_RE = re.compile(r"[^a-z0-9,_-]")


def binary(name: str = "nuclei") -> str | None:
    local = _PROJECT_BIN / name
    if local.is_file():
        return str(local)
    return shutil.which(name)


def _scoped_targets(targets, scope: ScopeGate, limit: int = 200) -> list[str]:
    out: list[str] = []
    seen = set()
    for item in targets or []:
        value = (str(item) or "").strip()
        if not value:
            continue
        probe = value if value.startswith(("http://", "https://")) else f"https://{value}"
        try:
            hostname(probe)
        except ValueError:
            continue
        if scope.check_targets([probe]):
            continue  # outside the authorized allowlist
        if probe not in seen:
            seen.add(probe)
            out.append(probe)
            if len(out) >= limit:
                break
    return out


def build_argv(executable: str, targets, severities, tags, rate_limit, concurrency) -> list[str]:
    argv = [
        executable, "-silent", "-jsonl", "-no-color", "-disable-update-check",
        "-rate-limit", str(max(1, min(int(rate_limit), 200))),
        "-concurrency", str(max(1, min(int(concurrency), 50))),
        "-timeout", "10", "-retries", "1",
    ]
    wanted = ",".join(s for s in SEVERITIES if s in set(severities or ()))
    if wanted:
        argv += ["-severity", wanted]
    if tags:
        clean = _TAG_RE.sub("", str(tags).lower())
        clean = ",".join(part for part in clean.split(",") if part)
        if clean:
            argv += ["-tags", clean]
    for url in targets:
        argv += ["-u", url]
    return argv


def run_nuclei(targets, scope: ScopeGate, severities=SEVERITIES, tags: str = "",
               rate_limit: int = 20, concurrency: int = 10, timeout: int = 180) -> dict:
    executable = binary()
    if not executable:
        return {
            "tool": "nuclei", "installed": False, "matches": [],
            "error": "nuclei is not installed (add it to tools/bin or your PATH)",
        }
    scoped = _scoped_targets(targets, scope)
    if not scoped:
        return {"tool": "nuclei", "installed": True, "matches": [], "error": "no in-scope targets"}
    argv = build_argv(executable, scoped, severities, tags, rate_limit, concurrency)
    try:
        result = subprocess.run(
            argv, shell=False, capture_output=True, text=True,
            timeout=max(10, min(int(timeout), 900)), errors="replace",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"tool": "nuclei", "installed": True, "matches": [], "error": str(exc)}
    matches = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except (ValueError, TypeError):
            continue
        matched_at = item.get("matched-at") or item.get("host") or item.get("url") or ""
        if matched_at and scope.check_targets([matched_at]):
            continue  # a match outside scope is dropped
        info = item.get("info", {}) if isinstance(item.get("info"), dict) else {}
        matches.append({
            "template_id": item.get("template-id", ""),
            "name": info.get("name", ""),
            "severity": info.get("severity", "unknown"),
            "matched_at": matched_at,
            "type": item.get("type", ""),
        })
    return {
        "tool": "nuclei", "installed": True, "targets": len(scoped),
        "matches": matches, "returncode": result.returncode,
        "error": result.stderr[:300] if result.returncode and not matches else "",
    }


def status() -> dict:
    return {"tool": "nuclei", "installed": bool(binary()), "path": binary() or ""}
