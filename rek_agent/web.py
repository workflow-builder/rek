"""Authenticated loopback mission control for durable REK research runs."""
from __future__ import annotations

import argparse
import hmac
import io
import ipaddress
import json
import mimetypes
import queue
import secrets
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlencode, urlsplit

from flask import Flask, Response, jsonify, request, send_file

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
    "app.js": "application/javascript", "flow.js": "application/javascript", "style.css": "text/css",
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
    "task_turns": 12,
    "task_tools": 40,
    "task_tokens": 50_000,
    "noise": "balanced",
    "osint": True,
    "workdir": ".",
}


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

    run.engine.on_event = emit
    try:
        if run.stop_requested:
            run.engine.stop()
        report = run.engine.run()
        if report.get("stopped_reason") not in {"complete", "completed"}:
            run.error = report.get("stopped_reason", "")
    except Exception as exc:
        run.error = str(exc)
        emit("stopped", {"reason": f"error: {exc}"})
    finally:
        run.done = True
        run.events.put({"kind": "_end", "data": {}, "t": time.time()})


def create_hunt(target: str, profile: Optional[EngagementProfile] = None) -> Run:
    profile = profile or _profile_for(target)
    planner = None
    if _DEFAULTS["adaptive"]:
        from .planning import ModelPlanner
        try:
            configure_model({"profile": "auto"})
        except ValueError:
            pass
        planner = ModelPlanner()
    engine = ResearchEngine.create(
        profile, Path(CONFIG_DIR) / "runs",
        EngineConfig(
            workers=_DEFAULTS["workers"], max_pages=_DEFAULTS["max_pages"],
            max_depth=_DEFAULTS["max_depth"], max_intents=_DEFAULTS["max_intents"],
            adaptive=_DEFAULTS["adaptive"], max_hosts=_DEFAULTS["max_hosts"],
            research_rounds=_DEFAULTS["research_rounds"], task_turns=_DEFAULTS["task_turns"],
            task_tools=_DEFAULTS["task_tools"], task_tokens=_DEFAULTS["task_tokens"],
            max_total_tokens=_DEFAULTS["max_total_tokens"],
        ),
        planner=planner,
    )
    engine._new_run()
    run = Run(run_id=engine.run_id, target=profile.target, db=str(engine.graph.path), engine=engine)
    RUNS[run.run_id] = run
    run.thread = threading.Thread(target=_run_agent, args=(run,), daemon=True, name=run.run_id)
    run.thread.start()
    return run


def load_hunt(run_dir: str | Path) -> Run:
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
    engine = ResearchEngine(profile, path, engine_settings)
    engine._planned_keys = {
        (task["role"], task["skill"], task["goal"]) for task in engine.graph.list_tasks()
    }
    if engine.config.adaptive:
        from .planning import ModelPlanner
        try:
            configure_model({"profile": "auto"})
        except ValueError:
            pass
        engine.planner = ModelPlanner()
    control = engine.queue.run_snapshot(engine.run_id)
    engine.status = control["state"]
    run = Run(
        run_id=engine.run_id, target=profile.target, db=str(engine.graph.path),
        engine=engine, done=True,
    )
    RUNS[run.run_id] = run
    return run


def session_catalog() -> list[dict]:
    sessions = []
    root = Path(CONFIG_DIR) / "runs"
    if not root.is_dir():
        return sessions
    for path in root.iterdir():
        if not path.is_dir() or not path.name.startswith("run-") or not (path / "profile.json").is_file():
            continue
        try:
            profile = EngagementProfile.from_file(path / "profile.json")
            queue = DurableQueue(path / "control.db")
            graph = KnowledgeGraph(path / "graph.db")
            try:
                control = queue.run_snapshot(path.name)
                counts = queue.counts(path.name)
                summary = graph.summary()
            finally:
                graph.close()
                queue.close()
            sessions.append({
                "run_id": path.name, "target": profile.target,
                "status": RUNS[path.name].engine.status if path.name in RUNS and RUNS[path.name].engine else control["state"],
                "done": RUNS[path.name].done if path.name in RUNS else control["state"] != "running",
                "updated": control["updated"], "tasks": counts,
                "queued": counts.get("queued", 0) + counts.get("running", 0),
                "assets": summary["assets"], "exchanges": summary["exchanges"],
                "findings": summary["findings"], "findings_by_status": summary["findings_by_status"],
            })
        except (OSError, ValueError):
            continue
    return sorted(sessions, key=lambda item: item["updated"], reverse=True)


def _run_path(run_id: str) -> Path:
    import re
    if not re.fullmatch(r"run-[a-f0-9]{16}", run_id):
        raise ValueError("invalid run ID")
    path = (Path(CONFIG_DIR) / "runs" / run_id).resolve()
    if path.parent != (Path(CONFIG_DIR) / "runs").resolve() or not path.is_dir():
        raise ValueError("unknown run")
    return path


@app.get("/api/sessions")
def sessions():
    return jsonify({"items": session_catalog()})


@app.post("/api/sessions/<run_id>/open")
def open_session(run_id: str):
    try:
        run = load_hunt(_run_path(run_id))
    except (OSError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 404
    return jsonify({"run_id": run.run_id, "target": run.target, "done": run.done})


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
    if not target and not _DEFAULTS["profile"]:
        return jsonify({"error": "target is required"}), 400
    try:
        scope_value = body.get("scope")
        if isinstance(scope_value, str):
            scope_entries = [line.strip() for line in scope_value.replace(",", "\n").splitlines() if line.strip()]
        elif isinstance(scope_value, list):
            scope_entries = [str(line).strip() for line in scope_value if str(line).strip()]
        else:
            scope_entries = []
        if scope_entries:
            profile = EngagementProfile(
                target=target, in_scope=scope_entries,
                execution=ExecutionProfile(_DEFAULTS["execution"]),
            )
            run = create_hunt(target, profile=profile)
        else:
            run = create_hunt(target or EngagementProfile.from_file(_DEFAULTS["profile"]).target)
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
        while True:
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
    run.engine.resume()
    pending = run.engine.queue.counts(run_id)
    queued = pending.get("queued", 0) + pending.get("running", 0)
    if run.done:
        run.done = False
        run.thread = threading.Thread(target=_run_agent, args=(run,), daemon=True, name=run.run_id)
        run.thread.start()
    return jsonify({"resumed": True, "queued": queued})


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


@app.get("/")
def index():
    return (Path(__file__).parent / "web_static" / "index.html").read_text(encoding="utf-8")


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
    parser.add_argument("--adaptive", dest="adaptive", action="store_true", default=True)
    parser.add_argument("--no-adaptive", dest="adaptive", action="store_false")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("the hunt console only binds to loopback")
    token = secrets.token_urlsafe(32)
    _DEFAULTS.update(
        profile=args.profile, scope=args.scope, out_scope=args.out_scope,
        execution=args.execution, workers=args.workers, max_pages=args.max_pages,
        max_depth=args.max_depth, max_intents=args.max_intents,
        adaptive=args.adaptive, max_hosts=args.max_hosts,
        research_rounds=args.research_rounds, token=token,
    )
    url = f"http://{args.host}:{args.port}/?" + urlencode({"token": token})
    restored = load_hunt(args.resume) if args.resume else None
    if restored:
        url += "&" + urlencode({"run": restored.run_id})
    print(f"REK hunt console: {url}")
    print(f"Profile: {args.profile or args.scope or 'target-derived'}; execution: {args.execution}")
    if not args.no_browser:
        launch(url)
    app.run(host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
