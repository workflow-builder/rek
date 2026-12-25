"""Terminal entry point for the REK adaptive agent.

    python3 -m rek_agent hunt example.com                  # swarm + local dashboard
    python3 -m rek_agent hunt example.com --no-dashboard   # terminal run
    python3 -m rek_agent run   --goal "map example.com" --scope scope.txt
    python3 -m rek_agent chat  --scope scope.txt            # interactive REPL
    python3 -m rek_agent models list                        # show model chain
    python3 -m rek_agent models add --name mygw --provider openai \
            --base-url http://127.0.0.1:1234/v1 --model my-model
    python3 -m rek_agent skills

Runs fully local (default profile `local` -> Ollama) or through APIs; everything
is overridable with REK_LLM_* environment variables, so a plain terminal session
drives it like a local tool.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from .config import CONFIG_DIR, AgentConfig, Profile
from .graph import KnowledgeGraph
from .providers import LLMClient
from .safety import ApprovalGate, Budget, ScopeGate
from .skills import load_skills, select_skills

try:
    from termcolor import colored
except Exception:  # pragma: no cover
    def colored(t, *a, **k):  # type: ignore
        return t


def _printer(verbose: bool):
    def emit(kind: str, data: dict):
        if kind == "turn":
            print(colored(f"\n── turn {data['n']}  {data['budget']}", "blue"))
        elif kind == "tool_call":
            print(colored(f"  → {data['name']}({_short(data['input'])})", "cyan"))
        elif kind == "tool_result":
            tag = colored("err", "red") if data["is_error"] else colored("ok", "green")
            print(f"    [{tag}] {data['preview']}")
        elif kind == "finding":
            print(colored(f"  ★ finding [{data['severity']}] {data['title']}", "yellow"))
        elif kind == "assistant":
            print(colored("\n" + data["text"], "white"))
        elif kind == "scope_block":
            print(colored(f"  ✗ scope denied: {data['targets']}", "red"))
        elif kind == "approval_block":
            print(colored(f"  ✗ blocked: {data['reason']}", "red"))
        elif kind == "llm_fallback":
            print(colored(f"  ~ provider {data['profile']} failed, trying next", "yellow"))
        elif kind == "agent_started":
            print(colored(f"\n▶ {data['role']} started ({data.get('skill', '')})", "green"))
        elif kind == "agent_finished":
            print(colored(f"■ {data['role']}: {data['status']}", "green" if data["status"] == "completed" else "yellow"))
        elif kind == "task_queued" and verbose:
            print(colored(f"  + queued {data['role']} / {data['skill']}", "blue"))
        elif kind == "stopped":
            print(colored(f"\n[stopped] {data['reason']}", "red"))
        elif verbose:
            print(colored(f"  . {kind}: {data}", "grey"))
    return emit


def _short(d: dict) -> str:
    s = ", ".join(f"{k}={str(v)[:60]}" for k, v in (d or {}).items())
    return s[:160]


def _build_agent(args, graph: KnowledgeGraph, emit):
    from .agent import AdaptiveAgent  # local import keeps `models` fast

    scope = ScopeGate.from_files(args.scope, getattr(args, "out_scope", None))
    if args.scope and not scope.enforcing:
        print(colored(f"[!] scope file {args.scope} unreadable or empty — refusing active tools without scope", "red"))
    approval = ApprovalGate(mode=args.autonomy, ask=_terminal_approver if args.autonomy == "approval" else None)
    budget = Budget(max_turns=args.max_turns, max_tool_calls=args.max_tools, max_tokens=args.max_tokens)
    skills = select_skills(args.skill or [])
    client = LLMClient(AgentConfig.load(), on_event=emit)
    return AdaptiveAgent(
        graph=graph, client=client, scope=scope, approval=approval,
        budget=budget, skills=skills, workdir=args.workdir, on_event=emit,
    )


def _terminal_approver(tool: str, args: dict, argv) -> bool:
    print(colored(f"\n[approval] run {tool}: {_short(args)}", "yellow"))
    try:
        return input("  allow? [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def cmd_run(args) -> int:
    emit = _printer(args.verbose)
    graph = KnowledgeGraph(args.db)
    agent = _build_agent(args, graph, emit)
    result = agent.run(args.goal)
    print(colored("\n" + "=" * 60, "blue"))
    print(colored(f"goal: {result.goal}", "white"))
    print(colored(f"turns: {result.turns}   assets: {result.assets}   "
                  f"tokens: {result.input_tokens}+{result.output_tokens}", "white"))
    print(colored(f"stopped: {result.stopped_reason}", "white"))
    if result.findings:
        print(colored(f"\nfindings ({len(result.findings)}):", "yellow"))
        for f in result.findings:
            print(f"  [{f['severity']}] {f['title']}")
    print(colored(f"\nknowledge graph: {args.db}", "grey"))
    graph.close()
    if result.stopped_reason.startswith("llm_unavailable"):
        return 1
    return 0 if result.stopped_reason == "complete" else 2


def cmd_chat(args) -> int:
    emit = _printer(args.verbose)
    graph = KnowledgeGraph(args.db)
    agent = _build_agent(args, graph, emit)
    print(colored("REK agent interactive session. Type a goal, or /quit.", "green"))
    try:
        while True:
            try:
                goal = input(colored("\nrek> ", "green")).strip()
            except EOFError:
                break
            if goal in ("/quit", "/exit", "exit", "quit"):
                break
            if not goal:
                continue
            agent.budget = Budget(max_turns=args.max_turns, max_tool_calls=args.max_tools, max_tokens=args.max_tokens)
            agent.run(goal)
    finally:
        graph.close()
    return 0


def _scope_entries(path):
    if not path:
        return []
    source = Path(path)
    if source.is_symlink() or not source.is_file() or source.stat().st_size > 1024 * 1024:
        raise ValueError(f"scope file is unreadable or too large: {path}")
    return [
        line.strip() for line in source.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _hunt_profile(args):
    from .programs import EngagementProfile, ExecutionProfile, RatePolicy

    if args.resume and not any((args.profile, args.target, args.scope)):
        return EngagementProfile.from_file(Path(args.resume) / "profile.json")
    if args.profile:
        profile = EngagementProfile.from_file(args.profile)
        if args.target and args.target != profile.target:
            raise ValueError("target and profile target disagree; use one of them")
        return profile
    if not args.target:
        raise ValueError("target, --profile, or --resume is required")
    execution = ExecutionProfile(args.execution)
    if args.scope:
        return EngagementProfile(
            target=args.target, in_scope=_scope_entries(args.scope),
            out_of_scope=_scope_entries(args.out_scope), execution=execution,
            rate=RatePolicy(requests_per_second=args.rate, concurrency=args.workers),
        )
    if args.out_scope:
        raise ValueError("--out-scope requires --scope")
    return EngagementProfile(
        target=args.target, in_scope=[args.target], execution=execution,
        rate=RatePolicy(requests_per_second=args.rate, concurrency=args.workers),
    )


def cmd_hunt(args) -> int:
    """Durable research run with the mission-control console by default."""
    from .engine import EngineConfig, ResearchEngine

    try:
        profile = _hunt_profile(args)
        config = EngineConfig(
            workers=args.workers, max_pages=args.max_pages, max_depth=args.max_depth,
            max_intents=args.max_intents, adaptive=args.adaptive,
            max_hosts=args.max_hosts, research_rounds=args.research_rounds,
        )
        planner = None
        if args.adaptive:
            from .planning import ModelPlanner
            planner = ModelPlanner()
        if args.dashboard:
            import secrets
            from urllib.parse import urlencode
            from . import web as console

            if args.host not in {"127.0.0.1", "localhost", "::1"}:
                raise ValueError("the hunt console only binds to loopback")
            token = secrets.token_urlsafe(32)
            console._DEFAULTS.update(
                profile=args.profile, scope=args.scope, out_scope=args.out_scope,
                execution=profile.execution.value, workers=args.workers,
                max_pages=args.max_pages, max_depth=args.max_depth,
                max_intents=args.max_intents, adaptive=args.adaptive, token=token,
            )
            run = console.create_hunt(profile.target, profile=profile)
            url = f"http://{args.host}:{args.port}/?" + urlencode({"token": token, "run": run.run_id})
            print(colored(f"REK hunt console: {url}", "green"))
            print(colored("The private URL contains a per-launch token. Keep it local.", "yellow"))
            if not args.no_browser:
                console.launch(url)
            console.app.run(
                host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False,
            )
            return 0

        emit = _printer(args.verbose)
        if args.resume:
            engine = ResearchEngine(profile, args.resume, config, emit, planner)
        else:
            engine = ResearchEngine.create(profile, Path(CONFIG_DIR) / "runs", config, emit, planner)
        try:
            report = engine.run()
            json_report = engine.save_report()
            markdown_report = engine.save_markdown()
            print(colored("\n" + "=" * 64, "blue"))
            print(colored(f"run: {engine.run_id} · state: {report['stopped_reason']}", "white"))
            print(colored(f"run directory: {engine.run_dir}", "grey"))
            print(colored(f"JSON report: {json_report}", "grey"))
            print(colored(f"Markdown report: {markdown_report}", "grey"))
            for finding in report["findings"]:
                print(f"  [{finding['severity']}] {finding['title']} · {finding['status']}")
            print(colored("Candidates and needs_review items require independent verification.", "yellow"))
            return 0 if report["stopped_reason"] == "completed" else 2
        finally:
            engine.close()
    except KeyboardInterrupt:
        return 130
    except (ValueError, OSError) as exc:
        print(colored(f"hunt error: {exc}", "red"), file=sys.stderr)
        return 1


def cmd_models(args) -> int:
    cfg = AgentConfig.load()
    if args.models_cmd == "add":
        cfg.profiles[args.name] = Profile(
            name=args.name, provider=args.provider, model=args.model,
            base_url=args.base_url, api_key_env=args.api_key_env,
        )
        if args.use:
            cfg.chain = [args.name] + [c for c in cfg.chain if c != args.name]
        path = cfg.save()
        print(colored(f"saved profile '{args.name}' to {path} (no key stored)", "green"))
        if args.api_key_env:
            print(f"  provide the key with:  export {args.api_key_env}=...")
        return 0
    if args.models_cmd == "chain":
        cfg.chain = [c.strip() for c in args.chain.split(",") if c.strip()]
        cfg.save()
        print(colored(f"fallback chain set: {cfg.chain}", "green"))
        return 0
    # list
    print(colored("profiles:", "white"))
    for name, p in cfg.profiles.items():
        mark = "→" if name in cfg.chain else " "
        key = f"${p.api_key_env}" + (" (set)" if p.api_key else " (missing)") if p.api_key_env else "no key"
        print(f"  {mark} {name:12} {p.provider:9} {p.model:28} {p.base_url}  [{key}]")
    print(colored(f"\nactive chain (failover order): {cfg.chain}", "cyan"))
    print(colored(f"config file: {CONFIG_DIR / 'agent.json'}", "grey"))
    return 0


def cmd_skills(args) -> int:
    skills = load_skills()
    if not skills:
        print("no skills found under skills/")
        return 0
    for s in skills:
        print(colored(f"{s.name}", "cyan") + f"  — {s.description}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rek_agent", description="REK adaptive recon agent")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_common(sp):
        sp.add_argument("--scope", help="in-scope allowlist file (deny-by-default)")
        sp.add_argument("--out-scope", help="out-of-scope file")
        sp.add_argument("--db", default="rek_agent_run.db", help="knowledge graph SQLite path")
        sp.add_argument("--autonomy", choices=["turbo", "approval"], default="turbo")
        sp.add_argument("--skill", action="append", help="skill name to load (repeatable)")
        sp.add_argument("--workdir", default=".")
        sp.add_argument("--max-turns", type=int, default=40)
        sp.add_argument("--max-tools", type=int, default=120)
        sp.add_argument("--max-tokens", type=int, default=400_000)
        sp.add_argument("-v", "--verbose", action="store_true")

    r = sub.add_parser("run", help="run one goal to completion")
    r.add_argument("--goal", required=True)
    add_common(r)
    r.set_defaults(func=cmd_run)

    c = sub.add_parser("chat", help="interactive session")
    add_common(c)
    c.set_defaults(func=cmd_chat)

    h = sub.add_parser("hunt", help="run a durable research swarm against an authorized target")
    h.add_argument("target", nargs="?", help="authorized exact host, URL, or *.domain scope shorthand")
    h.add_argument("--profile", help="engagement profile JSON (target may be omitted)")
    h.add_argument("--resume", help="existing run directory to resume")
    h.add_argument("--scope", help="published program allowlist; overrides target-derived scope")
    h.add_argument("--out-scope", help="program exclusions (requires --scope)")
    h.add_argument("--execution", choices=["passive", "external", "active", "authenticated", "source_assisted", "exploit_validation", "comprehensive"], default="comprehensive")
    h.add_argument("--rate", type=float, default=2.0, help="requests per second per host")
    h.add_argument("--workers", type=int, default=3)
    h.add_argument("--max-pages", type=int, default=40)
    h.add_argument("--max-depth", type=int, default=3)
    h.add_argument("--max-intents", type=int, default=100)
    h.add_argument("--max-hosts", type=int, default=25, help="maximum applications to map per wildcard root")
    h.add_argument("--research-rounds", type=int, default=6, help="maximum model research rounds per run")
    h.add_argument("--adaptive", dest="adaptive", action="store_true", default=True, help="enable model-driven research (default)")
    h.add_argument("--no-adaptive", dest="adaptive", action="store_false", help="use the legacy deterministic engine only")
    h.add_argument("--autonomy", choices=["turbo", "approval"], default="turbo", help=argparse.SUPPRESS)
    h.add_argument("--no-dashboard", dest="dashboard", action="store_false", default=True)
    h.add_argument("--host", default="127.0.0.1")
    h.add_argument("--port", type=int, default=5050)
    h.add_argument("--no-browser", action="store_true")
    h.add_argument("-v", "--verbose", action="store_true")
    h.set_defaults(func=cmd_hunt)

    m = sub.add_parser("models", help="manage model profiles / fallback chain")
    msub = m.add_subparsers(dest="models_cmd")
    msub.add_parser("list")
    ma = msub.add_parser("add")
    ma.add_argument("--name", required=True)
    ma.add_argument("--provider", required=True, choices=["anthropic", "openai", "ollama"])
    ma.add_argument("--model", default="")
    ma.add_argument("--base-url", required=True)
    ma.add_argument("--api-key-env", help="name of the env var holding the key")
    ma.add_argument("--use", action="store_true", help="put this profile first in the chain")
    mc = msub.add_parser("chain")
    mc.add_argument("--chain", required=True, help="comma-separated profile names")
    m.set_defaults(func=cmd_models)

    s = sub.add_parser("skills", help="list available skills")
    s.set_defaults(func=cmd_skills)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "models" and not getattr(args, "models_cmd", None):
        args.models_cmd = "list"
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
