"""Fixed-argv Go/Rust recon adapters with scope and resource controls.

External binary output is untrusted metadata. No arbitrary command lines, shell
expansion, provider URLs, or out-of-scope destinations are accepted here.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .safety import ScopeGate, hostname

_PROJECT_BIN = Path(__file__).resolve().parent.parent / "tools" / "bin"


def binary(name: str) -> str | None:
    local = _PROJECT_BIN / name
    if local.is_file():
        return str(local)
    return shutil.which(name)


def _hosts(lines: str, scope: ScopeGate, limit: int = 5000) -> set[str]:
    output = set()
    for line in lines.splitlines():
        value = line.strip()
        if not value:
            continue
        try:
            host = hostname(value).removeprefix("*.")
        except ValueError:
            continue
        if not scope.check_targets([host]):
            output.add(host)
            if len(output) >= limit:
                break
    return output


def discover_subdomains(domain: str, scope: ScopeGate, timeout: int = 60) -> dict:
    root = hostname(domain).removeprefix("*.")
    if scope.check_targets([root]):
        raise ValueError("subdomain discovery root is outside approved scope")
    candidates = set()
    sources = []
    errors = []
    for name in ("findomain", "subfinder"):
        executable = binary(name)
        if not executable:
            continue
        argv = [executable, "-t", root, "-q"] if name == "findomain" else [executable, "-d", root, "-silent"]
        try:
            result = subprocess.run(
                argv, shell=False, capture_output=True, text=True,
                timeout=timeout, errors="replace",
            )
            discovered = _hosts(result.stdout, scope)
            if discovered:
                sources.append({"tool": name, "candidates": len(discovered)})
                candidates.update(discovered)
            if result.returncode and not discovered:
                errors.append(f"{name}: exit {result.returncode}: {result.stderr[:240]}")
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"{name}: {exc}")
    return {
        "domain": root, "candidates": sorted(candidates),
        "sources": sources, "errors": errors,
    }


def probe_hosts(hosts: list[str], scope: ScopeGate, rate: int = 2, workers: int = 6, timeout: int = 120) -> dict:
    executable = binary("httpx")
    if not executable:
        return {"results": [], "error": "httpx is not installed", "tool": "httpx"}
    scoped = []
    for host in hosts:
        try:
            value = hostname(host).removeprefix("*.")
        except ValueError:
            continue
        if not scope.check_targets([value]):
            scoped.append(value)
    if not scoped:
        return {"results": [], "error": "no in-scope hosts", "tool": "httpx"}
    argv = [
        executable, "-silent", "-json", "-status-code", "-title", "-content-length",
        "-location", "-tech-detect", "-threads", str(max(1, min(workers, 50))),
        "-rate-limit", str(max(1, min(rate, 100))), "-timeout", "10",
    ]
    try:
        result = subprocess.run(
            argv, input="\n".join(f"https://{host}/" for host in scoped),
            shell=False, capture_output=True, text=True, timeout=timeout, errors="replace",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"results": [], "error": str(exc), "tool": "httpx"}
    output = []
    for line in result.stdout.splitlines():
        try:
            item = json.loads(line)
            url = item.get("url", "")
            if not url or scope.check_targets([url]):
                continue
            output.append({
                "host": hostname(url), "url": url, "status": item.get("status_code"),
                "title": item.get("title", ""), "bytes": item.get("content_length", 0),
                "location": item.get("location", ""), "technologies": item.get("tech", []),
            })
        except (ValueError, TypeError, json.JSONDecodeError):
            continue
    return {
        "results": output, "tool": "httpx", "returncode": result.returncode,
        "error": result.stderr[:300] if result.returncode and not output else "",
    }


def tool_status() -> dict:
    return {
        name: {"installed": bool(binary(name)), "language": language}
        for name, language in (("findomain", "rust"), ("subfinder", "go"), ("httpx", "go"))
    }
