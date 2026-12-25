"""REK's maintenance loop for existing reports and release evidence."""

import argparse
from contextlib import closing
from datetime import datetime, timezone
from http.client import HTTPException
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time

from rek_advisories import LEVELS, guidance, links_for, update_cache

BRIDGE = Path(__file__).resolve().parent / "review" / "evaluate.cjs"
LIMIT = 4 * 1024 * 1024
IMPACT = {"standard": 0, "important": 1, "essential": 2}


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def read(path):
    if not path.is_file():
        raise ValueError(f"Expected a regular file at {path}.")
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError(f"{path.name} exceeds 4 MiB.")
    return json.loads(raw.decode("utf-8"))


def evaluate(workspace, *, demo=False, feedback=None, checks=None):
    node = shutil.which("node")
    if not node:
        raise ValueError("REK defend requires Node.js 22+ to run the shared review policy.")
    payload = dict(workspace=workspace, demo=demo, feedback=feedback, checks=checks)
    proc = subprocess.run([node, str(BRIDGE)], input=encode(payload), capture_output=True,
                          timeout=30, encoding="utf-8", check=False)
    if proc.returncode:
        raise ValueError(proc.stderr.strip()[:400] or "Review policy failed.")
    return json.loads(proc.stdout)


def extend(old, new):
    """A saved work queue may grow. An import cannot rewrite prior decisions."""
    if not isinstance(new, dict) or new.get("project") != old["project"]:
        raise ValueError("Use one database per project.")
    for field in ("issues", "guides", "events"):
        values = new.get(field)
        if not isinstance(values, list) or values[:len(old[field])] != old[field]:
            raise ValueError(f"Imports may only append to {field}.")
    return new


def decide(item, issue, guide, tier, advisory, events):
    reviewed = item.get("assessment")
    severity = item["severity"]
    failed = [c["name"] for c in item["checks"] if c["result"] == "fail"]
    conflicts = [c["name"] for c in item["checks"] if c["result"] == "conflict"]
    flags = []
    if not reviewed:
        flags.append("Reported severity has no maintainer assessment.")
    elif issue["reported"] != severity:
        flags.append(f"Reported {issue['reported']}, reviewed {severity}.")
    if conflicts:
        flags.append("Conflicting job records need independent evidence.")
    if advisory and advisory.get("severity") in LEVELS and severity != advisory["severity"]:
        flags.append("Project and publisher ratings differ. Preserve the project rationale.")

    # Severity remains the supplied rating. Ordering is a separate policy decision.
    factors = {"severity": LEVELS.index(severity) + 1, "impact": IMPACT[tier],
               "failed_check": int(bool(failed)), "conflict": int(bool(conflicts))}
    rank = sum(factors.values())
    stage, action, reason = item["stage"], item["action"], item["reason"]
    remediation = [guide["advice"]]
    if advisory:
        if advisory.get("hold"):
            flags.append(advisory["hold"])
            if stage in ("patch", "approval", "closed"):
                stage, action, reason = "hold", "review_advisory", advisory["hold"]
        else:
            remediation.insert(0, f"Publisher's first patched version for {advisory['package']} "
                               f"is {advisory['first_patched']}. Confirm the release line, select "
                               "a supported fix and update the dependency and lockfile.")
    if failed:
        remediation.append("Investigate failed release checks before sign-off: " + ", ".join(failed))
    if stage == "closed":
        rank = 0
    rationale = events[reviewed - 1]["note"] if reviewed else None
    return {
        **item, "owner": issue["owner"], "area": issue["area"], "title": issue["title"],
        "reported": issue["reported"], "rationale": rationale, "impact": tier,
        "priority": rank, "factors": factors, "flags": flags, "advisory": advisory,
        "remediation": remediation, "guide": guide["id"], "stage": stage,
        "action": action, "reason": reason,
    }


def plan(evaluation, context, cache):
    pack = evaluation["workspace"]
    guides = {g["id"]: g for g in pack["guides"]}
    issues = {i["id"]: i for i in pack["issues"]}
    items = []
    for item in evaluation["items"]:
        issue = issues[item["id"]]
        tier = context["impact"].get(issue["area"], "standard")
        link = context["advisories"].get(issue["id"])
        items.append(decide(item, issue, guides[issue["guide"]], tier,
                            guidance(link, cache) if link else None, pack["events"]))
    # Only completed cases can inform follow-up. Never carry a prior check forward.
    resolved = {i["id"]: i for i in items if i["stage"] == "closed"}
    for item in items:
        item["precedents"] = [
            {"issue": k, "assessment": resolved[k]["rationale"],
             "decision": pack["events"][resolved[k]["approved"] - 1]["note"]}
            for k in item.pop("related") if k in resolved
        ]
    items.sort(key=lambda i: (-i["priority"], -i["factors"]["conflict"], -i["factors"]["failed_check"]))
    return {"project": pack["project"], "items": items, "open": len(items) - len(resolved),
            "next": next((i["id"] for i in items if i["action"]), None)}


def open_store(path):
    if path is not None and not path.exists():
        path.touch(mode=0o600, exist_ok=False)
    conn = sqlite3.connect(path if path else ":memory:", timeout=5)
    try:
        tables = {t[0] for t in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if tables and tables != {"defend_state", "defend_history"}:
            raise ValueError("Use a dedicated REK database.")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS defend_state (
                id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER, body TEXT);
            CREATE TABLE IF NOT EXISTS defend_history (
                version INTEGER PRIMARY KEY, recorded TEXT, changes TEXT);
        """)
        return conn
    except Exception:
        conn.close()
        raise


def load(conn):
    row = conn.execute("SELECT version, body FROM defend_state WHERE id=1").fetchone()
    return (row[0], json.loads(row[1])) if row else (0, {})


def commit(conn, version, state, changes):
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        latest = conn.execute("SELECT version FROM defend_state WHERE id=1").fetchone()
        if version != (latest[0] if latest else 0):
            raise ValueError("Workspace changed in another process. Reload and retry.")
        conn.execute("INSERT OR REPLACE INTO defend_state VALUES(1,?,?)",
                     (version + 1, encode(state)))
        conn.execute("INSERT INTO defend_history VALUES(?,?,?)",
                     (version + 1, datetime.now(timezone.utc).isoformat(), encode(changes)))


def process(conn, args):
    version, previous = load(conn)
    workspace = previous.get("workspace")
    if args.demo and workspace:
        raise ValueError("Demo initialization requires an empty database.")
    if args.workspace:
        new = read(args.workspace)
        workspace = extend(workspace, new) if workspace else new
    if not workspace and not args.demo:
        raise ValueError("Initialize with --workspace FILE or --demo.")
    batches = {}
    for key in ("feedback", "checks"):
        path = getattr(args, key)
        if path:
            batch = read(path)
            if not isinstance(batch, list) or not batch:
                raise ValueError(f"Expected a nonempty {key} array.")
            batches[key] = batch
    evaluation = evaluate(workspace, demo=args.demo, **batches)
    workspace = evaluation["workspace"]
    context = previous.get("context", {"impact": {}, "advisories": {}})
    if args.demo:
        context = {"impact": {"Exports": "essential", "Workers": "important"}, "advisories": {}}
    if args.context:
        context = read(args.context)
    links = links_for(context, workspace)
    supplied = read(args.advisories) if args.advisories else None
    if args.advisories and not isinstance(supplied, list):
        raise ValueError("Advisory metadata must be an array.")
    cache = update_cache(previous.get("cache", {}), links, supplied, args.refresh)
    report = plan(evaluation, context, cache)
    last = previous.get("decisions", {})
    current, changes = {}, []
    for item in report["items"]:
        key = item["id"]
        snapshot = {k: item.get(k) for k in ("stage", "action", "revision", "priority",
                                            "reason", "assessment", "approved", "advisory")}
        snapshot["evidence"] = [c.get("event") for c in item["checks"]]
        current[key] = snapshot
        if last.get(key) != snapshot:
            old_stage = last.get(key, {}).get("stage")
            changes.append({"issue": key, "before": old_stage, "after": item["stage"],
                            "reopened": old_stage == "closed" and item["stage"] != "closed",
                            "decision": snapshot})
    state = dict(workspace=workspace, context=context, cache=cache, decisions=current)
    if state != previous:
        commit(conn, version, state, changes)
        version += 1
    report.update(version=version, changes=changes)
    return report, workspace
class DefenseParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        raise ValueError(message)


def parser():
    p = DefenseParser(prog="rek.py defend", description=__doc__, allow_abbrev=False)
    source = p.add_mutually_exclusive_group()
    source.add_argument("--demo", action="store_true", help="start with fictional issues")
    source.add_argument("--workspace", type=Path, help="load or append a REK Review workspace")
    p.add_argument("--db", type=Path, help="persist workspace and decision history in SQLite")
    p.add_argument("--context", type=Path, help="local impact and ticket-to-advisory mappings")
    research = p.add_mutually_exclusive_group()
    research.add_argument("--advisories", type=Path, help="import a GitHub advisory JSON array locally")
    research.add_argument("--refresh", action="store_true", help="send only linked GHSA IDs to GitHub")
    p.add_argument("--checks", type=Path, help="build results for known revisions")
    p.add_argument("--feedback", type=Path, help="append maintainer decisions before check import")
    p.add_argument("--watch", type=int, metavar="SECONDS", help="watch --checks for new local results")
    p.add_argument("--history", action="store_true", help="print the last 20 stored decision batches")
    p.add_argument("--export", type=Path, help="export review workspace to a new JSON file")
    p.add_argument("--json", action="store_true", help="complete report, one JSON object per update")
    p.add_argument("--gate", action="store_true", help="exit 2 on empty or unresolved queue")
    return p


def display(report, as_json):
    if as_json:
        print(encode(report), flush=True)
        return
    print(f"{report['project']} · revision {report['version']} · {report['open']} open")
    for change in report["changes"]:
        if change["reopened"]:
            print(f"REOPENED {change['issue']} · {change['decision']['reason']}")
    for item in report["items"]:
        if item["action"]:
            print(f"{item['id']} | priority {item['priority']} | {item['owner']} | {item['reason']}")
    if report["next"]:
        top = report["items"][0]
        print(f"\nNext · {top['id']} · {top['title']}")
        print(f"  {top['impact']} business impact · {top['severity']} severity")
        for line in top["flags"] + top["remediation"]:
            print("  " + line)
        if top["advisory"]:
            print("  " + top["advisory"]["url"])
        for check in top["checks"]:
            print(f"  [{check['result']}] {check['name']}")
        for precedent in top["precedents"]:
            print(f"  Prior decision · {precedent['issue']} · {precedent['decision']}")
    sys.stdout.flush()


def history(conn, as_json):
    rows = conn.execute("SELECT version, recorded, changes FROM defend_history ORDER BY version DESC LIMIT 20")
    batches = [{"version": v, "at": ts, "changes": json.loads(body)} for v, ts, body in rows]
    if as_json:
        print(encode(batches))
        return
    for batch in batches:
        print(f"v{batch['version']} · {batch['at']}")
        for change in batch["changes"]:
            print(f"  {change['issue']} · {change['before'] or 'new'} → {change['after']}")


def execute(args):
    if args.history:
        if not args.db or not args.db.is_file() or any(
                v for k, v in vars(args).items() if k not in ("db", "history", "json")):
            raise ValueError("Use --history with an existing --db and optional --json.")
    if args.watch is not None:
        if (args.watch < 1 or not args.db or not args.db.is_file() or not args.checks or
                any((args.gate, args.export, args.feedback, args.refresh, args.context,
                     args.workspace, args.demo, args.advisories))):
            raise ValueError("Use --watch SECONDS with initialized --db, --checks and optional --json.")
    if args.export and (args.export.exists() or args.export == args.db or not args.export.parent.is_dir()):
        raise ValueError("Use a new workspace export path.")
    with closing(open_store(args.db)) as conn:
        if args.history:
            history(conn, args.json)
            return 0
        if args.watch:
            if not load(conn)[0]:
                raise ValueError("Initialize the workspace before watching.")
            last = None
            while True:
                try:
                    stamp = args.checks.stat()
                    signature = (stamp.st_ino, stamp.st_mtime_ns, stamp.st_size)
                except FileNotFoundError:
                    signature = None
                if signature is not None and signature != last:
                    try:
                        report, _ = process(conn, args)
                    except (ValueError, FileNotFoundError) as exc:
                        print(f"REK defend: batch rejected, waiting for new evidence. {exc}", file=sys.stderr)
                    else:
                        if last is None or report["changes"]:
                            display(report, args.json)
                    last = signature
                time.sleep(args.watch)
        report, workspace = process(conn, args)
        if args.export:
            with open(args.export, "x", encoding="utf-8",
                      opener=lambda path, flags: os.open(path, flags, 0o600)) as out:
                out.write(encode(workspace))
        display(report, args.json)
        if args.gate and (not report["items"] or report["open"]):
            return 2
        return 0


def main(argv=None):
    try:
        return execute(parser().parse_args(argv))
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, HTTPException, sqlite3.Error, subprocess.TimeoutExpired, RecursionError) as exc:
        print(f"REK defend: {exc}", file=sys.stderr)
        return 1
