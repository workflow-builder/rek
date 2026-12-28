"""Authenticated loopback mission control for durable REK research runs."""
from __future__ import annotations

import argparse
import hmac
import io
import ipaddress
import json
import mimetypes
import os
import queue
import re
import secrets
import shutil
import sqlite3
import threading
import time
import webbrowser
from collections import Counter
from contextlib import closing
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlencode, urlsplit

from flask import Flask, Response, g, jsonify, request, send_file

from .methodology import MethodologyStore
from .browser import BrowserSession
from .config import CONFIG_DIR
from .control import DurableQueue
from .engine import EngineConfig, ResearchEngine
from .graph import FINDING_STATUSES, KnowledgeGraph
from .model_runtime import configure as configure_model, status as model_status
from .programs import EngagementProfile, ExecutionProfile
from .reporting import redact
from .safety import ScopeGate, hostname
from .skills import load_skills

app = Flask(__name__, static_folder=None)
_ASSETS = {
    "app.js": "application/javascript", "flow.js": "application/javascript",
    "resources.js": "application/javascript", "agents_graph.js": "application/javascript",
    "style.css": "text/css", "methodology.js": "application/javascript",
    "methodology.css": "text/css",
}


@dataclass
class Run:
    run_id: str
    target: str
    db: str
    events: queue.Queue = field(default_factory=queue.Queue)
    done: bool = False
    thread: Optional[threading.Thread] = None
    engine: Optional[ResearchEngine] = None
    browsers: dict = field(default_factory=dict)
    error: str = ""
    stop_requested: bool = False
    created: float = field(default_factory=time.time)

    @property
    def orchestrator(self):
        return self.engine


RUNS: Dict[str, Run] = {}
_SESSION_LOCK = threading.Lock()
_SESSION_USERS: Counter[str] = Counter()
_DEFAULTS = {
    "profile": None,
    "scope": None,
    "out_scope": None,
    "execution": "comprehensive",
    "autonomy": "turbo",
    "workers": 3,
    "max_pages": 40,
    "max_depth": 3,
    "max_intents": 100,
    "adaptive": True,
    "max_hosts": 25,
    "research_rounds": 6,
    "token": "",
    # Retained for compatibility with the earlier prototype CLI.
    "max_tasks": 100,
    "max_total_tokens": 300_000,
    "max_seconds": 3600,
    "task_turns": 6,
    "task_tools": 18,
    "task_tokens": 25_000,
    "noise": "balanced",
    "osint": True,
    "workdir": ".",
}


def _page_cookie_name() -> str:
    # Cookies are shared across ports. Use a separate name for each console port.
    port = urlsplit(request.host_url).port or (443 if request.is_secure else 80)
    return f"rek_console_page_{port}"


def _authorized_request(require_token: bool = True):
    try:
        peer = ipaddress.ip_address(request.remote_addr or "").is_loopback
        host = urlsplit("//" + request.headers.get("Host", "")).hostname
    except ValueError:
        return False
    if not peer or host not in {"127.0.0.1", "localhost", "::1"}:
        return False
    origin = request.headers.get("Origin")
    if origin and urlsplit(origin).hostname not in {"127.0.0.1", "localhost", "::1"}:
        return False
    expected = _DEFAULTS["token"]
    if require_token and expected:
        supplied = request.headers.get("X-REK-Token", "") or request.args.get("token", "")
        # The page cookie only reloads the authenticated document. API calls,
        # including mutations, retain the explicit token requirement.
        if not supplied and request.path == "/" and request.method in {"GET", "HEAD"}:
            supplied = request.cookies.get(_page_cookie_name(), "")
        if not hmac.compare_digest(str(supplied), str(expected)):
            return False
    return True


@app.before_request
def protect_console():
    if request.path in {f"/static/{name}" for name in _ASSETS} and _authorized_request(require_token=False):
        return
    if not _authorized_request():
        return jsonify({"error": "local authenticated access required"}), 403


def _scope_for(target: str) -> ScopeGate:
    if _DEFAULTS["scope"]:
        return ScopeGate.from_files(_DEFAULTS["scope"], _DEFAULTS["out_scope"])
    return ScopeGate.from_entries([target])


def _scope_entries(path: Optional[str]) -> list[str]:
    if not path:
        return []
    source = Path(path)
    if source.is_symlink() or not source.is_file() or source.stat().st_size > 1024 * 1024:
        raise ValueError(f"scope file is unreadable or too large: {path}")
    return [
        line.strip() for line in source.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _profile_for(target: str) -> EngagementProfile:
    if _DEFAULTS["profile"]:
        return EngagementProfile.from_file(_DEFAULTS["profile"])
    target = hostname(target) if "://" not in target else target.strip()
    execution = ExecutionProfile(_DEFAULTS["execution"])
    if _DEFAULTS["scope"]:
        return EngagementProfile(
            target=target,
            in_scope=_scope_entries(_DEFAULTS["scope"]),
            out_of_scope=_scope_entries(_DEFAULTS["out_scope"]),
            execution=execution,
        )
    return EngagementProfile.for_target(target, execution)


def _run_agent(run: Run):
    def emit(kind: str, data: dict):
        run.events.put({"kind": kind, "data": data, "t": time.time()})

    run.error = ""
    run.engine.on_event = emit
    try:
        if run.stop_requested:
            run.engine.stop()
        report = run.engine.run()
        if report.get("stopped_reason") not in {"complete", "completed"}:
            run.error = report.get("stopped_reason", "")
    except Exception as exc:
        run.error = str(exc)
        run.engine.status = "failed"
        emit("stopped", {"reason": f"error: {exc}"})
    finally:
        run.done = True
        run.events.put({"kind": "_end", "data": {}, "t": time.time()})


def _start_run_thread(run: Run) -> bool:
    """Start a run thread unless one is already alive; safe against double-clicks/resume races."""
    with _SESSION_LOCK:
        if run.thread is not None and run.thread.is_alive():
            return False
        run.done = False
        run.error = ""
        run.stop_requested = False
        if run.engine is not None:
            run.engine.stop_event.clear()
            run.engine.status = "running"
            run.engine.resume()
        run.thread = threading.Thread(target=_run_agent, args=(run,), daemon=True, name=run.run_id)
        run.thread.start()
        return True


def create_hunt(
    target: str, profile: Optional[EngagementProfile] = None, overrides: Optional[dict] = None,
) -> Run:
    profile = profile or _profile_for(target)
    settings = {field: _DEFAULTS[field] for field in _ENGINE_FIELDS}
    settings.update(overrides or {})
    planner = None
    if settings["adaptive"]:
        from .planning import ModelPlanner
        try:
            configure_model({"profile": "auto"})
        except ValueError:
            pass
        planner = ModelPlanner()
    engine = ResearchEngine.create(
        profile, Path(CONFIG_DIR) / "runs",
        EngineConfig(**settings),
        planner=planner,
    )
    engine._new_run()
    run = Run(run_id=engine.run_id, target=profile.target, db=str(engine.graph.path), engine=engine)
    RUNS[run.run_id] = run
    _start_run_thread(run)
    return run


def load_hunt(run_dir: str | Path, adaptive: Optional[bool] = None) -> Run:
    """Restore an existing durable run for inspection or operator resume."""
    path = Path(run_dir).expanduser().resolve()
    if path.name in RUNS:
        return RUNS[path.name]
    profile = EngagementProfile.from_file(path / "profile.json")
    saved_config = {}
    config_path = path / "engine-config.json"
    if config_path.is_file():
        try:
            saved_config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            saved_config = {}
    engine_settings = EngineConfig(
        workers=_DEFAULTS["workers"], max_pages=_DEFAULTS["max_pages"],
        max_depth=_DEFAULTS["max_depth"], max_intents=_DEFAULTS["max_intents"],
        adaptive=False, max_hosts=_DEFAULTS["max_hosts"],
        research_rounds=_DEFAULTS["research_rounds"], task_turns=_DEFAULTS["task_turns"],
        task_tools=_DEFAULTS["task_tools"], task_tokens=_DEFAULTS["task_tokens"],
        max_total_tokens=_DEFAULTS["max_total_tokens"],
    )
    for key in vars(engine_settings):
        if key in saved_config and isinstance(saved_config[key], type(getattr(engine_settings, key))):
            setattr(engine_settings, key, saved_config[key])
    if adaptive is not None and adaptive != engine_settings.adaptive:
        engine_settings.adaptive = bool(adaptive)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(json.dumps(vars(engine_settings), indent=2), encoding="utf-8")
        os.chmod(config_path, 0o600)
    engine = ResearchEngine(profile, path, engine_settings)
    if not config_path.is_file():
        retired = engine.queue.retire_queued_roles(engine.run_id, set(engine.METHOD_ROLES))
        if retired:
            for task in engine.graph.list_tasks():
                if task["status"] == "queued" and task["role"] in engine.METHOD_ROLES:
                    engine.graph.update_task(
                        task["id"], "cancelled",
                        error="Retired unstarted legacy checklist task during research-engine upgrade.",
                    )
            engine.graph.log_event("legacy_checklist_retired", {"tasks": retired})
        config_path.write_text(json.dumps(vars(engine_settings), indent=2), encoding="utf-8")
        os.chmod(config_path, 0o600)
    engine._planned_keys = {
        (task["role"], task["skill"], task["goal"]) for task in engine.graph.list_tasks()
    }
    engine._operator_keys = {
        (task["role"], task["skill"], task["goal"])
        for task in engine.graph.list_tasks()
        if '"operator": true' in (task.get("goal") or "")
    }
    if engine.config.adaptive:
        from .planning import ModelPlanner
        try:
            configure_model({"profile": "auto"})
        except ValueError:
            pass
        engine.planner = ModelPlanner()
    control = engine.queue.run_snapshot(engine.run_id)
    engine.status = "completed" if control["state"] in {"running", "created"} else control["state"]
    run = Run(
        run_id=engine.run_id, target=profile.target, db=str(engine.graph.path),
        engine=engine, done=True,
    )
    RUNS[run.run_id] = run
    return run


@app.before_request
def track_session_use():
    # A delete must not close a database under an in-flight request (including
    # an open or resume). Otherwise, requests can still run concurrently.
    run_id = (request.view_args or {}).get("run_id")
    if run_id and request.endpoint != "delete_session":
        with _SESSION_LOCK:
            _SESSION_USERS[run_id] += 1
            g.session_in_use = run_id


@app.teardown_request
def release_session_use(_error):
    run_id = g.pop("session_in_use", None)
    if run_id:
        with _SESSION_LOCK:
            _SESSION_USERS[run_id] -= 1
            if not _SESSION_USERS[run_id]:
                del _SESSION_USERS[run_id]


def _delete_blocked(run: Optional[Run], state: str) -> str:
    if state not in {"completed", "failed", "cancelled"} or (
        run and (not run.done or (run.thread and run.thread.is_alive()))
    ):
        return "Only completed, failed or cancelled sessions can be deleted."
    if run and run.browsers:
        return "Close the session’s browser before deleting it."
    return ""


def session_catalog() -> list[dict]:
    sessions = []
    root = Path(CONFIG_DIR) / "runs"
    if not root.is_dir():
        return sessions
    for entry in root.iterdir():
        try:
            path = _run_path(entry.name)
            profile = EngagementProfile.from_file(path / "profile.json")
            with (
                closing(DurableQueue(path / "control.db")) as queue,
                closing(KnowledgeGraph(path / "graph.db")) as graph,
            ):
                control = queue.run_snapshot(path.name)
                counts = control["intents"]
                summary = graph.summary()
            run = RUNS.get(path.name)
            sessions.append({
                "run_id": path.name, "target": profile.target,
                "status": run.engine.status if run and run.engine else control["state"],
                "done": run.done if run else control["state"] != "running",
                "delete_blocked": _delete_blocked(run, control["state"]),
                "updated": control["updated"], "tasks": counts,
                "queued": counts.get("queued", 0) + counts.get("running", 0),
                "assets": summary["assets"], "exchanges": summary["exchanges"],
                "findings": summary["findings"], "findings_by_status": summary["findings_by_status"],
            })
        except (OSError, ValueError, sqlite3.Error):
            continue
    return sorted(sessions, key=lambda item: item["updated"], reverse=True)


def _run_path(run_id: str) -> Path:
    if not re.fullmatch(r"run-[a-f0-9]{16}", run_id):
        raise ValueError("invalid run ID")
    root = (Path(CONFIG_DIR) / "runs").resolve()
    path = root / run_id
    if path.is_symlink() or not path.is_dir() or path.resolve().parent != root:
        raise ValueError("unknown run")
    for name in ("profile.json", "control.db", "graph.db"):
        if (path / name).is_symlink() or not (path / name).is_file():
            raise ValueError("unknown run")
    return path


@app.get("/api/sessions")
def sessions():
    with _SESSION_LOCK:
        return jsonify({"items": session_catalog()})


@app.delete("/api/sessions/<run_id>")
def delete_session(run_id: str):
    with _SESSION_LOCK:
        if _SESSION_USERS[run_id]:
            return jsonify({"error": "Session is busy. Try again in a moment."}), 409
        try:
            path = _run_path(run_id)
            run = RUNS.get(run_id)
            if run and Path(run.db).resolve() != path / "graph.db":
                return jsonify({"error": "A different session with this ID is open."}), 409
            # Check the saved state even if this console never opened the session.
            uri = (path / "control.db").as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as db:
                row = db.execute("SELECT state FROM runs WHERE id = ?", (run_id,)).fetchone()
            if not row:
                return jsonify({"error": "unknown run"}), 404
            reason = _delete_blocked(run, row[0])
            if reason:
                return jsonify({"error": reason}), 409
            if run:
                if run.engine:
                    run.engine.close()
                RUNS.pop(run_id)
                run.events.put({"kind": "_end", "data": {}, "t": time.time()})
            shutil.rmtree(path)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 404
        except (OSError, sqlite3.Error):
            app.logger.exception("Could not delete session %s", run_id)
            return jsonify({"error": "Could not delete the session. Check local file permissions."}), 500
    return jsonify({"deleted": run_id})


@app.post("/api/sessions/<run_id>/open")
def open_session(run_id: str):
    try:
        run = load_hunt(_run_path(run_id))
    except (OSError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"run_id": run.run_id, "target": run.target, "done": run.done})


def _programs_root() -> Path:
    configured = os.environ.get("REK_PROGRAMS_DIR")
    if configured:
        return Path(configured).expanduser().resolve()
    return (Path(__file__).resolve().parent.parent.parent / "rek-research-workspace" / "targets").resolve()


def program_catalog() -> list[dict]:
    root = _programs_root()
    items = []
    if not root.is_dir():
        return items
    for path in sorted(root.glob("*-profile.json")):
        if path.is_symlink():
            continue
        try:
            profile = EngagementProfile.from_file(path)
        except (OSError, ValueError):
            continue
        stem = path.name.removesuffix("-profile.json")
        name = str(profile.source.get("program_name") or stem.replace("-", " ").title())
        items.append({
            "id": stem, "name": name, "target": profile.target,
            "scope_count": len(profile.in_scope), "execution": profile.execution.value,
            "notes": profile.notes[:600],
        })
    return items


def _program_path(program_id: str) -> Path:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,100}", program_id or ""):
        raise ValueError("invalid program ID")
    path = _programs_root() / f"{program_id}-profile.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError("unknown program")
    return path


def program_detail(program_id: str) -> dict:
    path = _program_path(program_id)
    profile = EngagementProfile.from_file(path)
    return {
        "id": program_id, "target": profile.target,
        "in_scope": profile.in_scope, "out_of_scope": profile.out_of_scope,
        "execution": profile.execution.value, "notes": profile.notes,
    }


@app.get("/api/programs")
def programs():
    return jsonify({"items": program_catalog()})


@app.get("/api/programs/<program_id>")
def program(program_id: str):
    try:
        return jsonify(program_detail(program_id))
    except (OSError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 404


_ENGINE_FIELDS = (
    "workers", "max_pages", "max_depth", "max_intents", "adaptive", "max_hosts",
    "research_rounds", "task_turns", "task_tools", "task_tokens", "max_total_tokens",
)
# Editable per-run limits, each with an inclusive (low, high) bound.
_SETTING_BOUNDS = {
    "workers": (1, 16), "max_pages": (1, 2000), "max_depth": (0, 12),
    "max_intents": (1, 5000), "max_hosts": (1, 500), "research_rounds": (0, 40),
    "task_tokens": (1000, 500_000), "max_total_tokens": (1000, 5_000_000),
}


def _settings_payload() -> dict:
    payload = {key: _DEFAULTS[key] for key in (*_SETTING_BOUNDS, "adaptive", "execution")}
    payload["executions"] = [profile.value for profile in ExecutionProfile]
    payload["bounds"] = {key: list(value) for key, value in _SETTING_BOUNDS.items()}
    return payload


def _engine_overrides(settings: dict) -> dict:
    if not isinstance(settings, dict):
        raise ValueError("settings must be an object")
    overrides = {}
    for key, (low, high) in _SETTING_BOUNDS.items():
        value = settings.get(key)
        if value in (None, ""):
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)) or int(value) != value:
            raise ValueError(f"{key} must be a whole number")
        if not low <= int(value) <= high:
            raise ValueError(f"{key} must be between {low} and {high}")
        overrides[key] = int(value)
    adaptive = settings.get("adaptive")
    if adaptive not in (None, ""):
        if not isinstance(adaptive, bool):
            raise ValueError("adaptive must be true or false")
        overrides["adaptive"] = adaptive
    return overrides


@app.get("/api/settings")
def run_settings():
    return jsonify(_settings_payload())


@app.get("/api/models")
def models():
    return jsonify(model_status())


@app.post("/api/models")
def select_model():
    body = request.get_json(force=True, silent=True) or {}
    try:
        return jsonify(configure_model(body))
    except (ValueError, OSError) as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/hunts")
def start_hunt():
    body = request.get_json(force=True, silent=True) or {}
    target = (body.get("target") or "").strip()
    selected_program = str(body.get("program") or "").strip()
    if not target and not _DEFAULTS["profile"] and not selected_program:
        return jsonify({"error": "target or program is required"}), 400
    try:
        scope_value = body.get("scope")
        if isinstance(scope_value, str):
            scope_entries = [line.strip() for line in scope_value.replace(",", "\n").splitlines() if line.strip()]
        elif isinstance(scope_value, list):
            scope_entries = [str(line).strip() for line in scope_value if str(line).strip()]
        else:
            scope_entries = []
        if selected_program:
            profile = EngagementProfile.from_file(_program_path(selected_program))
            if target:
                if profile.scope_gate().check_targets([target]):
                    raise ValueError(f"target '{target}' is outside the selected program's approved scope")
            else:
                target = profile.target
            profile.target = target
            if scope_entries and any(profile.scope_gate().check_targets([entry]) for entry in scope_entries):
                raise ValueError("custom scope must be a subset of the selected program")
        elif scope_entries:
            profile = EngagementProfile(
                target=target, in_scope=scope_entries,
                execution=ExecutionProfile(_DEFAULTS["execution"]),
            )
        elif _DEFAULTS["profile"]:
            profile = EngagementProfile.from_file(_DEFAULTS["profile"])
            if target:
                if profile.scope_gate().check_targets([target]):
                    raise ValueError(
                        f"target '{target}' is outside the console's default profile scope; "
                        "select a saved program or enter its authorized scope explicitly"
                    )
                profile.target = target
        else:
            profile = _profile_for(target)
        bad_target = profile.scope_gate().check_targets([profile.target])
        if bad_target:
            raise ValueError("target is outside the approved scope entries: " + ", ".join(bad_target))
        goals = str(body.get("goals") or "").strip()
        if len(goals) > 4000:
            raise ValueError("research direction must not exceed 4000 characters")
        context = body.get("context") or {}
        if not isinstance(context, dict):
            raise ValueError("context must be an object")
        for field in ("source_repositories", "api_schema_paths", "api_schemas"):
            values = context.get(field, [])
            if not isinstance(values, list) or any(not isinstance(value, str) or not value.strip() for value in values):
                raise ValueError(f"{field} must contain only nonempty strings")
            if len(values) > 20:
                raise ValueError(f"{field} exceeds 20 entries")
        profile.source_repositories = list(context.get("source_repositories", profile.source_repositories))
        profile.source = {
            **profile.source,
            **{key: context[key] for key in ("api_schema_paths", "api_schemas", "api_base_url") if key in context},
        }
        if "api_base_url" in context and not isinstance(context["api_base_url"], str):
            raise ValueError("api_base_url must be a string")
        for url in profile.source.get("api_schemas", []):
            if profile.scope_gate().check_targets([url]):
                raise ValueError("API schema URL is outside approved scope")
        if goals:
            profile.notes = (profile.notes + "\n\nOperator research direction:\n" + goals)[:12_000]
            profile.source = {**profile.source, "operator_goals": goals}
        run_options = body.get("settings") or {}
        overrides = _engine_overrides(run_options)
        execution_choice = run_options.get("execution")
        # A saved program defines its own authorized execution level; never raise it from the form.
        if execution_choice not in (None, "") and not selected_program:
            if execution_choice not in {profile.value for profile in ExecutionProfile}:
                raise ValueError("unknown execution profile")
            chosen = ExecutionProfile(execution_choice)
            if chosen == ExecutionProfile.AUTHENTICATED and not profile.identities:
                raise ValueError("authenticated execution requires a program with identities")
            profile.execution = chosen
        run = create_hunt(target or profile.target, profile=profile, overrides=overrides)
    except (ValueError, OSError) as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"run_id": run.run_id, "target": run.target}), 202


@app.post("/api/agent/start")
def start_legacy():
    return start_hunt()


@app.get("/api/agent/<run_id>/events")
def events(run_id: str):
    run = RUNS.get(run_id)
    if not run:
        return jsonify({"error": "unknown run"}), 404

    def stream():
        while RUNS.get(run_id) is run:
            try:
                event = run.events.get(timeout=30)
            except queue.Empty:
                yield ": keep-alive\n\n"
                continue
            name = "end" if event["kind"] == "_end" else "message"
            yield f"event: {name}\ndata: {json.dumps(event)}\n\n"
            if name == "end":
                break

    return Response(stream(), mimetype="text/event-stream")


@app.get("/api/agent/<run_id>/state")
def state(run_id: str):
    run = RUNS.get(run_id)
    if not run:
        return jsonify({"error": "unknown run"}), 404
    if run.engine:
        return jsonify({
            **run.engine.snapshot(), "activity": run.engine.graph.exchange_activity(),
            "done": run.done, "error": run.error,
        })
    graph = KnowledgeGraph(run.db)
    try:
        return jsonify({
            "run_id": run.run_id, "target": run.target, "status": "starting",
            "agents": [], "tasks": [], "coverage": [], "done": run.done,
            "error": run.error, "summary": graph.summary(),
            "created": run.created, "updated": time.time(), "activity": graph.exchange_activity(),
            "findings": graph.list_findings(), "assets": graph.list_assets(),
        })
    finally:
        graph.close()


@app.get("/api/agent/<run_id>/resources")
def resources(run_id: str):
    run = RUNS.get(run_id)
    if not run:
        return jsonify({"error": "unknown run"}), 404
    from .resource_graph import build

    pending = run.engine.queue.counts(run_id) if run.engine else {}
    ended = run.done and not (pending.get("queued", 0) + pending.get("running", 0))
    graph = run.engine.graph if run.engine else KnowledgeGraph(run.db)
    try:
        return jsonify(build(
            graph, request.args.get("host", "")[:253].lower(), ended, request.args.get("full", "")[:100],
        ))
    finally:
        if not run.engine:
            graph.close()


@app.post("/api/agent/<run_id>/stop")
def stop(run_id: str):
    run = RUNS.get(run_id)
    if not run:
        return jsonify({"error": "unknown run"}), 404
    run.stop_requested = True
    if run.engine and not run.done:
        run.engine.stop()
    for session in list(run.browsers.values()):
        session.stop()
    run.browsers.clear()
    return jsonify({"stopping": True})


@app.post("/api/agent/<run_id>/pause")
def pause(run_id: str):
    run = RUNS.get(run_id)
    if not run or not run.engine:
        return jsonify({"error": "unknown run"}), 404
    run.engine.pause()
    return jsonify({"paused": True})


@app.post("/api/agent/<run_id>/resume")
def resume(run_id: str):
    run = RUNS.get(run_id)
    if not run or not run.engine:
        return jsonify({"error": "unknown run"}), 404
    pending = run.engine.queue.counts(run_id)
    queued = pending.get("queued", 0) + pending.get("running", 0)
    saved_goals = (run.engine.profile.source.get("operator_goals") or "").strip()
    if queued == 0 and saved_goals and run.done:
        # Operator expects Resume with saved custom goals to continue researching them.
        run.engine.operator_followup_only = True
        run.engine.enqueue_operator_goals(saved_goals)
        pending = run.engine.queue.counts(run_id)
        queued = pending.get("queued", 0) + pending.get("running", 0)
    started = _start_run_thread(run)
    running = bool(run.thread and run.thread.is_alive())
    return jsonify({"resumed": started or running, "already_running": not started, "queued": queued})


@app.post("/api/agent/<run_id>/goals")
def update_goals(run_id: str):
    run = RUNS.get(run_id)
    if not run or not run.engine:
        return jsonify({"error": "unknown run"}), 404
    body = request.get_json(force=True, silent=True) or {}
    goals = body.get("goals")
    # An empty string clears the direction; a missing or non-text value is a mistake.
    if not isinstance(goals, str) or len(goals.strip()) > 4000:
        return jsonify({"error": "research direction is required and must not exceed 4000 characters"}), 400
    goals = goals.strip()
    profile = run.engine.profile
    base_notes = profile.notes.split("\n\nOperator research direction:\n", 1)[0]
    profile.notes = (base_notes + ("\n\nOperator research direction:\n" + goals if goals else ""))[:12_000]
    profile.source = {**profile.source, "operator_goals": goals}
    profile.save(run.engine.run_dir / "profile.json", overwrite=True)

    if goals:
        run.engine.operator_followup_only = True
    task_ids = run.engine.enqueue_operator_goals(goals) if goals else []
    started = False
    if task_ids:
        started = _start_run_thread(run)
        if not started and run.thread and run.thread.is_alive():
            # Engine is already running and will claim the newly queued tasks; keep queue unpaused.
            run.engine.resume()
    running = bool(run.thread and run.thread.is_alive())
    run.engine.graph.add_fact(
        "Operator research direction updated: " + goals if goals else "Operator research direction cleared",
        source="operator", agent_id="operator", task_id="steering",
    )
    run.events.put({
        "kind": "operator_goals", "t": time.time(),
        "data": {"goals": goals, "queued": len(task_ids), "task_ids": task_ids},
    })
    return jsonify({
        "run_id": run_id, "research_direction": goals,
        "queued": len(task_ids), "task_ids": task_ids,
        "resumed": bool(task_ids and (started or running)), "running": running,
    })


@app.post("/api/agent/<run_id>/intents")
def submit_intents(run_id: str):
    """Submit structured, scope-checked research proposals into a run's durable queue."""
    run = RUNS.get(run_id)
    if not run or not run.engine:
        return jsonify({"error": "unknown run"}), 404
    body = request.get_json(force=True, silent=True) or {}
    proposals = body.get("proposals")
    if proposals is None:
        proposals = [body]
    if not isinstance(proposals, list) or not proposals or len(proposals) > 10:
        return jsonify({"error": "proposals must be a list of 1 to 10 intent objects"}), 400

    from .skills import select_skills

    queued, rejected = [], []
    engine = run.engine
    for item in proposals:
        try:
            if not isinstance(item, dict):
                raise ValueError("proposal must be an object")
            role = str(item.get("role") or "")
            if role not in (engine.PLANNER_ROLES | engine.METHOD_ROLES | {"surface-mapper"}):
                raise ValueError(f"unsupported role: {role or 'missing'}")
            default_skill = engine.ROLE_DEFAULT_SKILLS.get(role, "")
            skill = str(item.get("skill") or default_skill)
            if not select_skills([skill]):
                raise ValueError(f"unknown skill: {skill}")
            goal = item.get("goal")
            if not isinstance(goal, dict):
                raise ValueError("goal must be an object")
            goal = {k: v for k, v in goal.items() if k != "operator"}
            url = goal.get("url")
            if role in engine.METHOD_ROLES or role == "surface-mapper":
                script_ok = role == "exploit-script" and isinstance(goal.get("script"), str) and 1 <= len(goal["script"]) <= 64_000
                if not script_ok and (not url or not isinstance(url, str) or not url.startswith(("http://", "https://"))):
                    raise ValueError(f"{role} requires an absolute HTTP(S) url")
            if url and engine.scope.check_targets([url]):
                raise ValueError("url is outside approved scope")
            domain = goal.get("domain")
            if domain and engine.scope.check_targets([f"https://{domain}"]):
                raise ValueError("domain is outside approved scope")
            priority = max(-100.0, min(150.0, float(item.get("priority", 110))))
            payload = {**goal, "operator": True}
            intent_id = engine._queue_intent(role, skill, payload, priority=priority, asset_id=goal.get("asset_id"))
            if intent_id:
                queued.append({"intent_id": intent_id, "role": role, "url": url or domain})
            else:
                rejected.append({"role": role, "reason": "duplicate or operator task budget already queued"})
        except Exception as exc:  # noqa: BLE001 - report per-proposal validation errors without failing batch
            rejected.append({"role": item.get("role") if isinstance(item, dict) else "", "reason": str(exc)[:240]})

    if queued:
        engine.operator_followup_only = True
    if queued and not (run.thread and run.thread.is_alive()):
        # Resume existing queued work rather than replaying a whole initial recon seed.
        engine.queue.resume(engine.run_id)
        engine.resume()
        _start_run_thread(run)
    running = bool(run.thread and run.thread.is_alive())
    return jsonify({"run_id": run_id, "queued": queued, "rejected": rejected, "running": running})


@app.post("/api/agent/<run_id>/findings/<int:finding_id>")
def review(run_id: str, finding_id: int):
    run = RUNS.get(run_id)
    if not run:
        return jsonify({"error": "unknown run"}), 404
    body = request.get_json(force=True, silent=True) or {}
    status = body.get("status", "")
    if status not in FINDING_STATUSES:
        return jsonify({"error": "invalid review status"}), 400
    graph = run.engine.graph if run.engine else KnowledgeGraph(run.db)
    try:
        graph.update_finding_status(finding_id, status, str(body.get("note", ""))[:4000])
        item = graph.get_finding(finding_id)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404
    finally:
        if not run.engine:
            graph.close()
    run.events.put({"kind": "finding_review", "data": {"id": finding_id, "status": status}, "t": time.time()})
    return jsonify(item)


@app.get("/api/agent/<run_id>/exchanges")
def exchanges(run_id: str):
    run = RUNS.get(run_id)
    if not run:
        return jsonify({"error": "unknown run"}), 404
    graph = run.engine.graph if run.engine else KnowledgeGraph(run.db)
    try:
        items = graph.list_exchanges(
            limit=request.args.get("limit", 200, int), offset=request.args.get("offset", 0, int)
        )
        return jsonify({"items": items})
    finally:
        if not run.engine:
            graph.close()


@app.get("/api/agent/<run_id>/exchanges/<int:exchange_id>")
def exchange_detail(run_id: str, exchange_id: int):
    run = RUNS.get(run_id)
    if not run or not run.engine:
        return jsonify({"error": "unknown run"}), 404
    exchange = run.engine.graph.get_exchange(exchange_id)
    if not exchange:
        return jsonify({"error": "unknown exchange"}), 404
    try:
        full_request = run.engine.http.recorder.replay_request(exchange_id)
        full_response = run.engine.http.recorder.full_response(exchange_id)
        return jsonify({
            "id": exchange_id,
            "request": {
                **full_request,
                "headers": {key: ("<redacted>" if key.lower() in {
                    "authorization", "cookie", "proxy-authorization", "x-api-key",
                } else value) for key, value in full_request.get("headers", {}).items()},
                "body": redact(full_request.get("body", b"").decode("utf-8", "replace")),
            },
            "response": {
                **full_response,
                "body": redact(full_response.get("body", b"").decode("utf-8", "replace")),
            },
        })
    except Exception:
        return jsonify(exchange)


@app.post("/api/agent/<run_id>/exchanges/<int:exchange_id>/replay")
def replay(run_id: str, exchange_id: int):
    run = RUNS.get(run_id)
    if not run or not run.engine:
        return jsonify({"error": "unknown run"}), 404
    try:
        response = run.engine.http.replay(exchange_id, task_id="operator-replay")
        return jsonify({
            "original_evidence_id": exchange_id, "evidence_id": response.evidence_id,
            "status": response.status, "final_url": response.final_url,
            "body_preview": redact(response.text[:4000]),
        })
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.get("/api/agent/<run_id>/artifacts/<artifact_id>")
def artifact(run_id: str, artifact_id: str):
    run = RUNS.get(run_id)
    if not run or not run.engine:
        return jsonify({"error": "unknown run"}), 404
    try:
        content = run.engine.store.get(artifact_id)
        kind = run.engine.store._meta(artifact_id)["kind"]
    except Exception as exc:
        return jsonify({"error": str(exc)}), 404
    mime = {
        "browser-screenshot": "image/png", "http-response-body": "application/octet-stream",
        "browser-dom": "text/html", "command-stdout": "text/plain", "command-stderr": "text/plain",
    }.get(kind) or mimetypes.guess_type(artifact_id)[0] or "application/octet-stream"
    return send_file(io.BytesIO(content), mimetype=mime, download_name=f"{artifact_id[:12]}.bin")


@app.post("/api/agent/<run_id>/browser")
def browser_start(run_id: str):
    run = RUNS.get(run_id)
    if not run or not run.engine:
        return jsonify({"error": "unknown run"}), 404
    if not run.engine.profile.allows_browser:
        return jsonify({"error": "browser research requires an authenticated, exploit-validation, or comprehensive profile"}), 403
    body = request.get_json(force=True, silent=True) or {}

    def emit(kind, data):
        run.events.put({"kind": kind, "data": data, "t": time.time()})

    try:
        session = BrowserSession(
            run.engine.graph, run.engine.scope, run.engine.store,
            headless=bool(body.get("headless", True)), channel=body.get("channel", "chrome"),
            on_event=emit,
        )
        session.start()
        run.browsers[session.id] = session
        return jsonify(session.snapshot()), 201
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.get("/api/agent/<run_id>/browser")
def browser_list(run_id: str):
    run = RUNS.get(run_id)
    if not run:
        return jsonify({"error": "unknown run"}), 404
    return jsonify({"sessions": [session.snapshot() for session in run.browsers.values()]})


def _browser_action_run(run_id, browser_id):
    run = RUNS.get(run_id)
    if not run:
        return None, (jsonify({"error": "unknown run"}), 404)
    session = run.browsers.get(browser_id)
    if not session:
        return None, (jsonify({"error": "unknown browser session"}), 404)
    return (run, session), None


@app.post("/api/agent/<run_id>/browser/<browser_id>/action")
def browser_action(run_id: str, browser_id: str):
    pair, error = _browser_action_run(run_id, browser_id)
    if error:
        return error
    _, session = pair
    body = request.get_json(force=True, silent=True) or {}
    action = body.get("action")
    if action not in {"goto", "click", "fill", "press", "wait", "screenshot", "content", "cookies", "evaluate", "url"}:
        return jsonify({"error": "unsupported browser action"}), 400
    try:
        return jsonify(session.execute(body))
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/agent/<run_id>/browser/<browser_id>/takeover")
def browser_takeover(run_id: str, browser_id: str):
    pair, error = _browser_action_run(run_id, browser_id)
    if error:
        return error
    _, session = pair
    try:
        session.take_over()
        return jsonify(session.snapshot())
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/agent/<run_id>/browser/<browser_id>/handback")
def browser_handback(run_id: str, browser_id: str):
    pair, error = _browser_action_run(run_id, browser_id)
    if error:
        return error
    _, session = pair
    session.hand_back()
    return jsonify(session.snapshot())


@app.post("/api/agent/<run_id>/browser/<browser_id>/stop")
def browser_stop(run_id: str, browser_id: str):
    pair, error = _browser_action_run(run_id, browser_id)
    if error:
        return error
    run, session = pair
    session.stop()
    run.browsers.pop(browser_id, None)
    return jsonify({"stopped": True})


@app.get("/api/agent/<run_id>/dedup")
def dedup(run_id: str):
    run = RUNS.get(run_id)
    if not run or not run.engine:
        return jsonify({"error": "unknown run"}), 404
    return jsonify({"clusters": run.engine.dedup.clusters()})


@app.get("/api/agent/<run_id>/report")
def report(run_id: str):
    run = RUNS.get(run_id)
    if not run:
        return jsonify({"error": "unknown run"}), 404
    if run.engine:
        path = run.engine.run_dir / "report.json"
        if path.is_file():
            return jsonify(json.loads(path.read_text(encoding="utf-8")))
        return jsonify(run.engine.build_report("complete" if run.done else "running"))
    return jsonify({"run_id": run_id, "target": run.target, "status": "starting"})


@app.get("/api/agent/<run_id>/report.md")
def markdown_report(run_id: str):
    run = RUNS.get(run_id)
    if not run or not run.engine:
        return jsonify({"error": "unknown run"}), 404
    path = run.engine.save_markdown()
    return Response(path.read_text(encoding="utf-8"), mimetype="text/markdown")


@app.get("/api/skills")
def skills():
    return jsonify([
        {"name": skill.name, "description": skill.description, "phase": skill.phase}
        for skill in load_skills()
    ])


@app.get("/api/methodology")
def methodology_catalog():
    response = jsonify(MethodologyStore().catalog())
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/methodology/<key>")
def methodology_detail(key):
    try:
        data = MethodologyStore().detail(key, request.args.get("attempt") or None)
    except KeyError as error:
        return jsonify({"error": str(error.args[0])}), 404
    data.pop("evidence", None)
    response = jsonify(data)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/methodology/<key>/evidence/<evidence_id>")
def methodology_evidence(key, evidence_id):
    try:
        data = MethodologyStore().evidence(key, request.args.get("attempt") or None, evidence_id)
    except KeyError as error:
        return jsonify({"error": str(error.args[0])}), 404
    response = jsonify(data)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def index():
    page = (Path(__file__).parent / "web_static" / "index.html").read_text(encoding="utf-8")
    token = str(_DEFAULTS["token"])
    # Bootstrap from the authenticated response, including in a new browser tab.
    page = page.replace("<head>", '<head><meta name="rek-console-token" content="' + escape(token, quote=True) + '">', 1)
    response = Response(page, mimetype="text/html")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    if token:
        response.set_cookie(
            _page_cookie_name(), token, httponly=True, samesite="Strict",
            secure=request.is_secure, path="/",
        )
    return response


@app.get("/static/<path:name>")
def web_asset(name: str):
    if name not in _ASSETS:
        return jsonify({"error": "unknown asset"}), 404
    return Response(
        (Path(__file__).parent / "web_static" / name).read_text(encoding="utf-8"),
        mimetype=_ASSETS[name],
    )


def launch(url: str) -> None:
    if not webbrowser.open(url):
        print("Open this private local URL:", url)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="rek_agent.web")
    parser.add_argument("--profile")
    parser.add_argument("--resume", help="existing run directory to restore for inspection or resume")
    parser.add_argument("--scope")
    parser.add_argument("--out-scope")
    parser.add_argument("--execution", choices=[p.value for p in ExecutionProfile], default="comprehensive")
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--max-pages", type=int, default=40)
    parser.add_argument("--max-depth", type=int, default=3)
    parser.add_argument("--max-intents", type=int, default=100)
    parser.add_argument("--max-hosts", type=int, default=25)
    parser.add_argument("--research-rounds", type=int, default=6)
    parser.add_argument("--adaptive", dest="adaptive", action="store_true", default=None)
    parser.add_argument("--no-adaptive", dest="adaptive", action="store_false")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("the hunt console only binds to loopback")
    token = os.environ.get("REK_CONSOLE_TOKEN") or secrets.token_urlsafe(32)
    explicit_adaptive = args.adaptive
    if args.adaptive is None:
        args.adaptive = True
    _DEFAULTS.update(
        profile=args.profile, scope=args.scope, out_scope=args.out_scope,
        execution=args.execution, workers=args.workers, max_pages=args.max_pages,
        max_depth=args.max_depth, max_intents=args.max_intents,
        adaptive=args.adaptive, max_hosts=args.max_hosts,
        research_rounds=args.research_rounds, token=token,
    )
    url = f"http://{args.host}:{args.port}/?" + urlencode({"token": token})
    restored = load_hunt(args.resume, adaptive=explicit_adaptive) if args.resume else None
    if restored:
        url += "&" + urlencode({"run": restored.run_id})
    print(f"REK hunt console: {url}")
    print(f"Profile: {args.profile or args.scope or 'target-derived'}; execution: {args.execution}")
    if not args.no_browser:
        launch(url)
    app.run(host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
