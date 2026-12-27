"""Live operator playbook loader: re-reads markdown thought-process/lessons file on change.

Path resolution (generic, no engagement-specific defaults):
1. REK_OPERATOR_PLAYBOOK environment variable (path to a UTF-8 markdown file), or
2. <run_dir>/operator_playbook_path.txt pointer file written by the operator/coordinator.

Re-read by mtime so appending a new lesson immediately affects every subsequently spawned agent.
When the file exceeds max_chars, keeps the beginning (standing rules/tool syntax) AND the end
(latest appended lessons) so fresh lessons are never truncated away.
"""
from __future__ import annotations

import os
from pathlib import Path

_CACHE: dict[str, tuple[float, str]] = {}


def load_operator_playbook(max_chars: int = 8000, run_dir=None) -> str:
    raw = (os.environ.get("REK_OPERATOR_PLAYBOOK") or "").strip()
    if not raw and run_dir:
        try:
            ptr = Path(run_dir) / "operator_playbook_path.txt"
            if ptr.is_file():
                raw = ptr.read_text(encoding="utf-8").strip()
        except Exception:
            raw = ""
    if not raw:
        return ""
    try:
        p = Path(raw).expanduser()
        if not p.is_file():
            return ""
        key = str(p.resolve())
        mtime = p.stat().st_mtime
        cached = _CACHE.get(key)
        if cached and cached[0] == mtime:
            text = cached[1]
        else:
            text = p.read_text(encoding="utf-8", errors="replace")
            _CACHE[key] = (mtime, text)
    except Exception:
        return ""

    text = text.strip()
    if len(text) <= max_chars:
        return text
    head_budget = min(4200, int(max_chars * 0.45))
    tail_budget = max_chars - head_budget - 80
    return (
        text[:head_budget]
        + "\n\n[... middle omitted for length — newest appended lessons below ...]\n\n"
        + text[-tail_budget:]
    )
