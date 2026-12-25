"""Summarise a run as a graph: hosts linked to what was collected and what is planned.

Read-only. Every count comes from the run's knowledge graph; generated test
payload URLs are excluded with the same rule the research planner uses.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from urllib.parse import urlsplit

from .graph import KnowledgeGraph
from .research_map import experiment_url, parameters, route_template

MAX_ITEMS = 60
URL = re.compile(r"https?://[^\s'\"<>;,]+")
QUESTION_KIND = re.compile(r"Derived from observed ([a-z-]+) route semantics")
ENDED = {"completed", "limited", "failed", "cancelled"}


def host_of(value: str) -> str:
    """Host name for a URL, host:port or bare domain; empty when there is none."""
    value = str(value or "").strip()
    try:
        return (urlsplit(value if "://" in value else "//" + value).hostname or "").lower()
    except ValueError:
        return ""


def _goal(task: dict) -> dict:
    try:
        goal = json.loads(task["goal"] or "{}")
    except ValueError:
        return {}
    return goal if isinstance(goal, dict) else {}


def build(graph: KnowledgeGraph, host: str = "", ended: bool = False, full: str = "") -> dict:
    """Return hosts and nodes. `host` narrows node counts and items, never the links.

    Each node lists its first items; the node named by `full` lists all of them.

    `ended` means no more work will run, so waiting work is a gap and not a plan.
    """
    assets = [item for item in graph.list_assets() if not experiment_url(item["value"])]
    asset_host = {item["id"]: host_of(item["value"]) for item in assets}
    tested = {item["id"] for item in graph.coverage() if item["state"] == "tested"}
    tasks = graph.list_tasks()
    nodes = {}
    goals = {task["id"]: _goal(task) for task in tasks}
    task_host = {
        task["id"]: asset_host.get(task["asset_id"], "") or host_of(
            goals[task["id"]].get("url") or goals[task["id"]].get("domain") or goals[task["id"]].get("host") or "")
        for task in tasks
    }

    def add(key, group, label, where, text, status, *, done=False, count=1, **ref):
        node = nodes.setdefault(key, {
            "key": key, "group": group, "label": label, "total": 0, "done": 0,
            "links": defaultdict(int), "items": [], "more": False, "statuses": defaultdict(int),
        })
        if where:
            node["links"][where] += count
        if host and where != host:
            return
        node["total"] += count
        node["done"] += count if done else 0
        node["statuses"][status] += count
        if key != full and len(node["items"]) >= MAX_ITEMS:
            node["more"] = True
            return
        node["items"].append({"text": str(text)[:400], "host": where, "status": status, **ref})

    requests = defaultdict(int)
    for target, count in graph.exchange_targets():
        requests[host_of(target)] += count

    # Collected. Several assets can describe one host or one route.
    hosts = {name for name in [*asset_host.values(), *task_host.values(), *requests] if name}
    for name in sorted(hosts, key=lambda item: (-requests[item], item)):
        reached = requests[name] > 0
        add("hosts", "collected", "Hosts", name, name, "contacted" if reached else "not contacted", done=reached)
    routes, names = {}, {}
    for item in assets:
        if not item["value"].startswith(("http://", "https://")):
            continue
        where = asset_host[item["id"]]
        key = (where, route_template(item["value"]))
        routes[key] = routes.get(key, False) or item["id"] in tested
        for name in parameters(item["value"]):
            names[(where, name)] = True
    for (where, route), is_tested in sorted(routes.items()):
        status = "tested" if is_tested else "not tested"
        add("routes", "collected", "Routes", where, route, status, done=is_tested)
        if not is_tested:
            add("untested", "gap", "Routes not tested", where, route, status)
    for where, name in sorted(names):
        add("parameters", "collected", "Parameters", where, name, "observed")
    for name, count in sorted(requests.items(), key=lambda item: -item[1]):
        add("requests", "collected", "Requests", name, f"{count} captured", "captured", count=count)

    # Work.
    for task in tasks:
        goal, where = goals[task["id"]], task_host[task["id"]]
        status = task["status"]
        text = goal.get("url") or goal.get("domain") or goal.get("host") or goal.get("objective") or task["skill"]
        if goal.get("parameter"):
            text = f"{goal['parameter']} · {text}"
        if status in {"failed", "cancelled"} or (ended and status not in ENDED):
            label = "failed" if status == "failed" else "not run"
            add("unfinished", "gap", "Tasks not finished", where, f"{task['role']} · {text}", label, task=task["id"])
        elif status not in ENDED:
            add("task:" + task["role"], "planned", task["role"], where, text, status, task=task["id"])

    for item in graph.list_hypotheses():
        located = URL.search(item["statement"])
        where = (asset_host.get(item["asset_id"], "") or task_host.get(item["task_id"], "")
                 or (host_of(located.group()) if located else ""))
        if item["status"] == "inconclusive":
            add("inconclusive", "gap", "Inconclusive questions", where, item["statement"], "inconclusive")
        elif item["status"] != "open":
            add("answers", "collected", "Answered questions", where, item["statement"], item["status"])
        elif item["task_id"]:
            continue  # The linked task already represents this work.
        elif ended:
            add("unanswered", "gap", "Unanswered questions", where, item["statement"], "open")
        else:
            kind = QUESTION_KIND.search(item["rationale"] or "")
            kind = kind.group(1) if kind else "research"
            add("question:" + kind, "planned", kind + " questions", where, item["statement"], "open")

    for item in graph.list_facts():
        where = asset_host.get(item["asset_id"], "") or task_host.get(item["task_id"], "")
        add("facts", "collected", "Shared facts", where, item["content"], item["source"] or "agent")
    for item in graph.list_findings():
        if item["status"] in {"rejected", "duplicate"}:
            continue
        where = asset_host.get(item["asset_id"], "") or task_host.get(item["task_id"], "")
        reviewed = item["status"] not in {"candidate", "needs_review"}
        add("findings", "finding", "Findings", where, item["title"], item["status"].replace("_", " "),
            done=reviewed, finding=item["id"])

    summary = {name: {"name": name, "requests": requests[name], "routes": 0, "planned": 0, "findings": 0}
               for name in hosts}
    for node in nodes.values():
        field = {"routes": "routes", "findings": "findings"}.get(node["key"])
        field = field or ("planned" if node["group"] == "planned" else None)
        for name, count in node["links"].items():
            entry = summary.setdefault(name, {"name": name, "requests": 0, "routes": 0, "planned": 0, "findings": 0})
            if field:
                entry[field] += count
    ranked = sorted(summary.values(), key=lambda item: (
        -item["findings"], -item["planned"], -item["requests"], -item["routes"], item["name"]))
    return {"host": host, "ended": ended, "hosts": ranked, "nodes": list(nodes.values())}
