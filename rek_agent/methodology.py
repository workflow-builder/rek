"""Read-only projection of existing local challenge records for Methodology.

No engine imports, execution, inference, or writes to the research workspace.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import shutil
import sqlite3
import tempfile
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MISSING = "Not recorded"
FLAG = re.compile(r"(?:HTB|flag|CTF)\{[^}\r\n]{1,512}\}", re.I)
SECRET = re.compile(r"password|secret|authorization|cookie|api.?key|access.?token|refresh.?token|verify.?token|(?:^|[_-])token$|^flags?$", re.I)
LIMIT = 50_000
PRIVATE_FIELDS = {"reasoning", "analysis", "thinking", "chain_of_thought"}


def workspace_root():
    configured = os.environ.get("REK_METHODOLOGY_WORKSPACE")
    if configured:
        path = Path(configured).expanduser()
        return path / "challenges" if (path / "challenges").is_dir() else path
    return Path(__file__).resolve().parents[2] / "rek-research-workspace" / "challenges"


def stamp(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value) if 0 < value < 1e12 else None
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.replace(tzinfo=timezone.utc).timestamp() if parsed.tzinfo is None else parsed.timestamp()
        except ValueError:
            pass
    return None


def decode(value):
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return value


def safe(value, key=""):
    if SECRET.search(key):
        return "[redacted]" if value else MISSING
    if isinstance(value, dict):
        return {str(k): safe(v, str(k)) for k, v in value.items() if str(k).lower() not in PRIVATE_FIELDS}
    if isinstance(value, list):
        return [safe(v) for v in value]
    if not isinstance(value, str):
        return value
    value = FLAG.sub("[flag recorded; value redacted]", value)
    value = re.sub(r"(?i)\bBearer\s+[\w.~+/=-]+", "Bearer [redacted]", value)
    value = re.sub(r'''(?im)((?:password|secret|api[_-]?key|(?:access|refresh|verify)[_-]?token|token|cookie|authorization)["']?\s*[:=]\s*)[^\r\n,]+''', r"\1[redacted]", value)
    value = re.sub(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+", "[token redacted]", value)
    if key.lower() in {"url", "target", "target_url"}:
        try:
            url = urlsplit(value)
            if url.scheme in {"http", "https"}:
                query = [(k, "[redacted]" if SECRET.search(k) or "token" in k.lower() else v) for k, v in parse_qsl(url.query, keep_blank_values=True)]
                host = (url.hostname or "") + ((":" + str(url.port)) if url.port else "")
                value = urlunsplit((url.scheme, host, url.path, urlencode(query), ""))
        except ValueError:
            pass
    return value


def accepted_response(response):
    """Only explicit platform acceptance counts; HTTP success is insufficient."""
    status = response.get("platform_status")
    if status is False or status == 0:
        return False
    if isinstance(status, str) and status.lower() in {"error", "failed", "rejected", "incorrect", "false"}:
        return False
    if status is True or status == 1 or (isinstance(status, str) and status.lower() in {"success", "accepted", "correct"}):
        return True
    message = str(response.get("message") or "").strip().lower().rstrip(".! ")
    return message in {"flag accepted", "correct flag", "challenge owned successfully", "successfully owned", "already owned", "already solved"}


def prose(value):
    if value is None or value == "" or value == [] or value == {}:
        return MISSING
    return safe(value) if isinstance(value, str) else json.dumps(safe(value), ensure_ascii=False, indent=2)


def readable(value):
    """Format saved fields without generating an explanation or new conclusions."""
    value = safe(decode(value))
    if isinstance(value, dict):
        lines = []
        for key, item in value.items():
            if item is None or item == "":
                continue
            if key in {"created", "updated", "timestamp", "summary_timestamp"} and stamp(item):
                try:
                    item = datetime.fromtimestamp(stamp(item), timezone.utc).isoformat()
                except (ValueError, OverflowError, OSError):
                    pass
            lines.append(f"{str(key).replace('_', ' ').capitalize()}: {readable(item)}")
        return "\n".join(lines) or MISSING
    if isinstance(value, list):
        return "\n".join(readable(item) for item in value) or MISSING
    return prose(value)


def record_title(prefix, value):
    label = " ".join(readable(value).split())
    return prefix if label == MISSING else f"{prefix}: {label[:100]}{'…' if len(label) > 100 else ''}"


def saved_fields(record, fields):
    return readable({key: record[key] for key in fields if key in record})


def milestone_reason(kind, record):
    """A presentation filter over explicit verdicts, never a solve-path inference."""
    positive = {"confirmed", "supported", "validated", "accepted", "verified", "succeeded", "positive", "proven"}
    negative = {"rejected", "failed", "refuted", "disproven", "inconclusive", "negative", "unverified", "candidate", "duplicate", "falsified", "blocked", "needs_review"}
    values = {key: str(record.get(key) or "").strip().lower() for key in ("status", "verdict", "verification")}
    if any(value in negative for value in values.values()):
        return None
    keys = ("verdict",) if kind == "experiments" else ("status",) if kind in {"hypotheses", "routes"} else ("status", "verification") if kind == "findings" else ()
    for key in keys:
        if values[key] in positive:
            return f"Recorded {key}: {values[key]}"
    return None


def brief(value, limit=320):
    """Keep complete saved sentences; the length preference is a soft limit."""
    value = safe(decode(value))
    if isinstance(value, list):
        value = joined(*(brief(item, limit) for item in (value if limit is None else value[:3])))
    if isinstance(value, dict):
        value = next((value[key] for key in ("summary", "objective", "observation", "message", "final_text") if isinstance(value.get(key), str) and value[key].strip()), "")
    if not isinstance(value, str) or not value.strip():
        return MISSING
    value = re.sub(r"```[\s\S]*?```|~~~[\s\S]*?~~~", "", value)
    value = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", value)
    lines = [line.strip(" #*-\t") for line in value.splitlines()
             if not re.match(r"\s*(?:[$>] |(?:curl|wget|python\d*|bash|sh|nc|nmap)\s|\[Code block)", line)]
    value = " ".join(lines)
    value = re.sub(r"`[^`]*`", "", value)
    value = re.sub(r"(?:/Users/|/home/|/tmp/)[^\s,;]+", "", value)
    value = re.sub(r"\b(?:evidence|exchange|task|experiment)[ _-]ids?\s*[:=#]?\s*(?:\[[^\]]*\]|[\w-]+)", "", value, flags=re.I)
    value = re.sub(r"https?://\S+", lambda match: public_location(match[0]), value)
    value = " ".join(value.split()).strip(" ,;:.")
    if not value or value in {MISSING, "{}", "[]"}:
        return MISSING
    if limit is None:
        return value if value.endswith((".", "!", "?", "…")) else value + "."
    sentences = re.split(r"(?<=[.!?])\s+(?=[A-Z])", value)
    output = ""
    for sentence in sentences[:2]:
        if output and len(output) + 1 + len(sentence) > limit:
            break
        output += (" " if output else "") + sentence
    return output if output.endswith((".", "!", "?", "…")) else output + "."


def public_location(value):
    try:
        url = urlsplit(str(value))
        return url.hostname or MISSING
    except ValueError:
        return MISSING


def count_value(value):
    if isinstance(value, (list, dict)):
        return len(value)
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def joined(*parts):
    return " ".join(dict.fromkeys(part for part in parts if part and part != MISSING)) or MISSING


def quantity(n, singular, plural=None):
    return f"{n} {singular if n == 1 else plural or singular + 's'}"


def task_story(record, captures, calls=None):
    goal, result = decode(record.get("goal")), decode(record.get("result"))
    goal = goal if isinstance(goal, dict) else {"objective": goal}
    result = result if isinstance(result, dict) else {"summary": result}
    role = record.get("role")
    titles = {"orchestrator-planner": "Chose the next checks", "js-analyst": "Reviewed client-side code",
              "misconfiguration-analyst": "Reviewed application settings", "cors-reviewer": "Reviewed cross-origin responses",
              "evidence-challenger": "Reviewed a reported finding"}
    objective = brief(goal.get("objective"), 220)
    title = titles.get(role) or (objective.rstrip(".") if objective != MISSING else "Completed a research task")
    action = "Goal: " + objective if objective != MISSING else MISSING
    activity = []
    labels = {"http_probe": "HTTP probe", "py_exec": "local program run", "analyze_javascript": "script review",
              "http_evidence": "response capture", "submit_flag": "verification submission"}
    for name, n in (calls or {}).items():
        if name in labels:
            activity.append(quantity(n, labels[name]))
    if activity:
        action = joined(action, "The log records " + ", ".join(activity) + ".")
    observations = []
    if role == "orchestrator-planner":
        accepted, rejected = count_value(result.get("accepted")), count_value(result.get("rejected"))
        if accepted is not None:
            observations.append(f"Selected {accepted} follow-up {'task' if accepted == 1 else 'tasks'}" + (f" and set aside {quantity(rejected, 'proposal')}." if rejected else "."))
        meaningful = bool(accepted)
        # Accepted here means queued work, never a confirmed finding.
        badge = "Planning"
    else:
        summary = brief(result.get("summary") or result.get("final_text") or result.get("observations"), 350)
        if summary != MISSING:
            observations.append(summary)
        measurements = [("scripts_analyzed", "script", "reviewed"), ("source_maps_analyzed", "source map", "reviewed"),
                        ("endpoints_recorded", "endpoint", "identified"), ("findings", "finding", "reported")]
        facts = []
        for key, label, verb in measurements:
            n = count_value(result.get(key))
            if n is not None:
                facts.append(quantity(n, label) + " " + verb)
        if facts:
            observations.append(", ".join(facts).capitalize() + ".")
        stopped = str(result.get("stopped_reason") or "").replace("_", " ").strip()
        if stopped:
            observations.append("The task stopped: " + (brief(stopped, 100)))
        errors = count_value(result.get("errors"))
        if errors:
            observations.append(f"{errors} errors were recorded.")
        meaningful = bool(observations or captures)
        badge = "Task outcome"
    if captures:
        responses = Counter(str(c.get("status")) for c in captures if c.get("status") is not None)
        statuses = ", ".join(f"{n} × HTTP {status}" for status, n in responses.most_common(3) if status.isdigit())
        observations.append("Saved " + quantity(len(captures), "response") + (f" ({statuses})." if statuses else "."))
    rationale = brief(result.get("rationale"), 180)
    if rationale != MISSING and role != "orchestrator-planner":
        observations.append(rationale)
    next_step = brief(result.get("next_step"), 220)
    if next_step == MISSING:
        planned = brief(goal.get("next_step"), 220)
        next_step = "Planned follow-up: " + planned if planned != MISSING else MISSING
    if role == "orchestrator-planner" and rationale != MISSING:
        action = rationale
    if role == "orchestrator-planner" and isinstance(result.get("accepted"), list):
        # The packed planner rationale can contain already-clipped fragments.
        # Prefer its complete, structured decisions; never reconstruct a fragment.
        decisions = []
        for decision in result["accepted"]:
            if not isinstance(decision, dict):
                continue
            objective = brief(decision.get("objective"), None)
            reason = brief(decision.get("rationale"), None)
            if objective != MISSING:
                decisions.append(objective + "\nReason: " + reason)
        if decisions:
            action = "\n\n".join(decisions)
    status = str(record.get("status") or "").lower()
    if status in {"failed", "cancelled", "inconclusive"}:
        badge = status.capitalize()
    return dict(title=title, action=action, result=joined(*observations), next=next_step, badge=badge, include=meaningful)


def step_story(step, record, tasks, captures, calls):
    """A concise retrospective of saved facts; it does not generate next actions."""
    kind = step["kind"]
    data = record.get("data", record) if isinstance(record, dict) else {}
    data = data if isinstance(data, dict) else {}
    task = tasks.get(str(step.get("task_id")), {}).get("record", {})
    context = task_story(task, []) if task else {}
    story = dict(title=step["title"], action=MISSING, result=MISSING, next=brief(step["next_step"], 220), badge="Recorded", include=False)
    if kind == "task_result":
        return task_story(data, captures.get(str(step["task_id"]), []), calls.get(str(step["task_id"])))
    if kind == "start":
        target = data.get("target")
        story.update(action="Started the recorded attempt" + (f" for {public_location(target) if '://' in str(target) else brief(target, 100).rstrip('.')}" if target else "") + "." if step["source"] else MISSING,
                     result="Initial discoveries: Not recorded.", badge="Start")
    elif kind == "capture":
        request, response = decode(data.get("request")), decode(data.get("response"))
        request = request if isinstance(request, dict) else {}
        response = response if isinstance(response, dict) else {}
        method = str(request.get("method") or "").upper()
        host = public_location(request.get("url"))
        story["title"] = (method + " response" if method else "Captured a response") + (f" · {host}" if host != MISSING else "")
        story["action"] = (f"Sent a {method} request" if method else "Captured a response") + (f" to {host}." if host != MISSING else ".")
        status = response.get("status")
        story["result"] = f"The server returned HTTP {status}." if status is not None else "Response status: Not recorded."
        body_size = count_value(response.get("body_size"))
        if body_size is not None: story["result"] += f" The response contained {body_size:,} bytes."
        headers = response.get("headers")
        if isinstance(headers, dict):
            content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), None)
            if content_type: story["result"] += " Content type: " + brief(content_type, 80)
        preview = response.get("body_preview")
        if isinstance(preview, str):
            title = re.search(r"<title\b[^>]*>(.*?)</title\s*>", preview[:65536], re.I | re.S)
            if title:
                story["result"] += " Page title: " + brief(html.unescape(re.sub(r"<[^>]*>", "", title[1])), 100)
            if "[flag recorded; value redacted]" in preview:
                story["result"] += " A flag-shaped value appears in this response."
        story["include"] = not task.get("result")
    elif kind in {"hypotheses", "experiments", "findings"}:
        label = data.get("statement") or data.get("name") or data.get("title")
        story["title"] = brief(label, 90).rstrip(".") if label else step["title"]
        story["action"] = brief(label, 240)
        status = data.get("verdict") or data.get("status")
        state = "Outcome: " + brief(status, 80) if status else MISSING
        story["result"] = joined(brief(data.get("detail"), 260), state, brief(data.get("rationale"), 180))
        if data.get("status") == "verified" and data.get("verification") == "unverified":
            story["result"] = joined(brief(data.get("detail"), 260), "The finding is marked verified, but its verification field is still unverified. Confirmation is unclear.")
            story["badge"] = "Unclear confirmation"
        else:
            story["badge"] = str(status or "Recorded").replace("_", " ").capitalize()
        story["include"] = kind == "findings" or (kind == "experiments" and status in {"inconclusive", "failed", "completed"} and not task.get("result"))
    elif kind == "flag_observed":
        story.update(title="Flag appeared in the saved output", action=context.get("action", MISSING),
                     result="A flag-shaped value was saved. Its value is hidden; platform acceptance is a separate step.", badge="Flag observed")
        if not data.get("exchange_id"):
            story.update(title="Flag saved in the attempt summary", result="The attempt summary contains a flag. The discovery action and time were not recorded.")
    elif kind == "verification":
        accepted = step["outcome"] == "Accepted by the platform"
        story.update(title="Platform accepted the result" if accepted else "Platform returned a submission result",
                     action="Submitted a result for verification.", result="The platform explicitly accepted the result." if accepted else brief(data.get("message")),
                     badge="Verified" if accepted else "Submission response", include=True)
    elif kind == "notes":
        story.update(action="Saved a written account of this stage.", result=brief(data.get("text"), 420), badge="Undated account", include=True)
    elif kind == "missing":
        story.update(result=MISSING, badge="Not recorded")
    elif kind == "summary":
        state = "The saved attempt summary marks the challenge solved." if data.get("solved") is True else "The saved attempt summary does not confirm a solve."
        story.update(action="Saved the attempt outcome.", result=state, badge="Attempt outcome", include=True)
    else:
        event = record.get("kind")
        if event == "tool_call":
            story.update(title="Requested " + str(data.get("name") or "a tool").replace("_", " "), action=context.get("action", MISSING), result="The tool was requested. Its result is recorded separately.")
        elif event == "tool_decision":
            allowed = data.get("allowed")
            story.update(title="Tool request allowed" if allowed is True else "Tool request blocked" if allowed is False else "Tool permission checked",
                         result="The request passed the permission check." if allowed is True else "The request did not pass the permission check." if allowed is False else MISSING)
        elif event == "tool_result":
            preview = decode(data.get("preview"))
            preview = preview if isinstance(preview, dict) else {}
            story.update(title=str(data.get("name") or "Tool").replace("_", " ").capitalize() + " returned",
                         action=context.get("action", MISSING), result=brief(preview.get("summary") or preview.get("message"), 300))
            if story["result"] == MISSING:
                story["result"] = "The tool returned an error." if data.get("is_error") else "The tool returned output. A concise outcome was not recorded."
        elif event == "route_state":
            story.update(title=brief(data.get("title"), 90).rstrip("."), action=context.get("action", MISSING),
                         result="This line of investigation was marked " + brief(data.get("status"), 80), badge=str(data.get("status") or "Recorded").capitalize())
        elif event == "run_end":
            story.update(title="Task finished", action=context.get("action", MISSING), result=joined(f"The task ended after {data['turns']} turns." if isinstance(data.get("turns"), int) else MISSING, f"It reported {data['findings']} findings." if isinstance(data.get("findings"), int) else MISSING), include=not task.get("result"), badge="Task outcome")
        elif event in {"task_exception", "negative_result", "operator_handoff"}:
            story.update(action=context.get("action", MISSING), result=brief(data.get("message") or data.get("error") or data.get("summary"), 300), include=not task.get("result"), badge="Recorded outcome")
        else:
            story.update(action=context.get("action", MISSING), result=brief(data.get("observation") or data.get("summary") or data.get("message"), 300))
    return story


def present_steps(steps, evidence, task_records):
    """Attach readable details and exact source references to an existing history."""
    by_locator = {s["source"]["locator"]: s for s in steps if s["source"] and s["kind"] != "flag_observed"}
    milestones = []
    first_capture = next((s["id"] for s in steps if s["kind"] == "capture"), None)
    task_contexts = {}
    captures = defaultdict(list)
    calls = defaultdict(Counter)
    for step in steps:
        if step["kind"] == "capture" and step.get("task_id"):
            response = evidence[step["source"]["id"]]["record"].get("response", {})
            captures[str(step["task_id"])].append({"status": response.get("status")} if isinstance(response, dict) else {})
        elif step["kind"] == "event" and step.get("task_id"):
            event = evidence[step["source"]["id"]]["record"]
            if event.get("kind") == "tool_call" and isinstance(event.get("data"), dict):
                name = event["data"].get("name")
                if isinstance(name, str): calls[str(step["task_id"])][name] += 1
    for task in task_records.values():
        context = task["record"]
        result = decode(context.get("result"))
        if isinstance(result, dict):
            result = saved_fields(result, ("summary", "final_text", "objective", "stopped_reason", "errors"))
        task_contexts[task["source"]["id"]] = dict(objective=readable(context.get("goal")), result=readable(result),
                                                status=prose(context.get("status")), updated=stamp(context.get("updated")))
    for step in steps:
        source = step["source"]
        record = evidence.get(source["id"], {}).get("record", {}) if source else {}
        record = record if isinstance(record, dict) else {}
        data = record.get("data", record)
        data = data if isinstance(data, dict) else {}
        kind = step["kind"]
        task = task_records.get(str(step["task_id"])) if step["task_id"] is not None else None
        presentation = dict(objective=MISSING, action=MISSING,
                            observation=readable(data), significance=step["rationale"],
                            next_decision=step["next_step"], task_context_id=task["source"]["id"] if task else None,
                            links=[], missing_links=[], linkage=MISSING)
        if task:
            presentation["links"].append({"label": "Recorded task context", "relation": "task_id", "source": task["source"]})
        elif step["task_id"]:
            presentation["missing_links"].append("Task context: " + MISSING)

        if kind == "capture":
            request, response = decode(data.get("request")), decode(data.get("response"))
            request = request if isinstance(request, dict) else {"record": request}
            response = response if isinstance(response, dict) else {"record": response}
            label = " ".join(str(request.get(key) or "") for key in ("method", "url")).strip()
            step["title"] = record_title("Captured response", label or data.get("tool"))
            presentation["action"] = saved_fields({"tool": data.get("tool"), **request}, ("tool", "method", "url", "artifact", "body_artifact", "body_size", "record"))
            presentation["observation"] = saved_fields(response, ("status", "url", "body_preview", "artifact", "body_artifact", "body_size", "elapsed_ms", "record"))
        elif kind in {"event", "start"} and record.get("kind"):
            event_kind = record["kind"]
            if event_kind == "tool_call":
                step["title"] = record_title("Tool requested", data.get("name"))
                presentation["action"] = saved_fields(data, ("name", "input"))
                presentation["observation"] = MISSING
            elif event_kind == "tool_result":
                step["title"] = record_title("Tool returned", data.get("name"))
                presentation["observation"] = saved_fields(data, ("name", "is_error", "preview", "result", "output"))
            elif event_kind == "tool_decision":
                step["title"] = record_title("Tool permission recorded", data.get("tool"))
                presentation["observation"] = saved_fields(data, ("tool", "allowed", "decided_by"))
            elif event_kind == "route_state":
                step["title"] = record_title("Route status recorded", data.get("title"))
                presentation["observation"] = saved_fields(data, ("title", "status", "updated"))
            elif event_kind == "run_start":
                step["title"] = record_title("Task started", data.get("role"))
                presentation["objective"] = readable(data.get("goal"))
            else:
                presentation["observation"] = readable(data)
        elif kind in {"hypotheses", "experiments", "findings"}:
            name_key = {"hypotheses": "statement", "experiments": "name", "findings": "title"}[kind]
            step["title"] = record_title({"hypotheses": "Hypothesis", "experiments": "Experiment", "findings": "Finding"}[kind], data.get(name_key))
            presentation["action"] = prose(data.get(name_key))
            presentation["observation"] = saved_fields(data, ("detail", "evidence", "status", "verdict", "verification", "review_note", "updated"))
        elif kind in {"flag_observed", "missing", "notes"} or not source:
            presentation["observation"] = step["captured"]
        elif kind == "start":
            presentation["action"] = "Run created"
            presentation["observation"] = saved_fields(data, ("target", "state", "created"))

        # IDs are resolved only within the selected attempt.
        # Shared task IDs supply context; they never establish a causal edge.
        refs = [(key, "exchanges", data.get(key)) for key in ("evidence_id", "baseline_evidence_id", "test_evidence_id", "control_evidence_id", "exchange_id")]
        refs.append(("hypothesis_id", "hypotheses", data.get("hypothesis_id")))
        if isinstance(data.get("evidence_ids"), list):
            refs += [("evidence_ids", "exchanges", value) for value in data["evidence_ids"]]
        for relation, table, value in refs:
            if value is None or isinstance(value, (dict, list, bool)) or value == "":
                continue
            label = relation.replace("_id", "").replace("_", " ").capitalize()
            target = by_locator.get(f"{table}/{value}") if source else None
            if target:
                presentation["links"].append({"label": label, "relation": relation, "source": target["source"], "step_id": target["id"], "step_number": target["number"]})
            else:
                presentation["missing_links"].append(f"{label} ({value}): {MISSING}")
        direct_links = [link for link in presentation["links"] if link["relation"] != "task_id"]
        if direct_links:
            presentation["linkage"] = "Explicit source references are available below. A reference does not by itself establish why the next action was chosen."
        step["presentation"] = presentation
        story = step_story(step, record, task_records, captures, calls)
        if step["id"] == first_capture:
            story["include"] = True
            story["badge"] = "First response"
        step["story"] = story
        step["title"] = story["title"]
        reason = milestone_reason("routes" if record.get("kind") == "route_state" else kind, data)
        if kind == "start": reason = "Recorded starting context" if source else "Starting context: " + MISSING
        if kind == "flag_observed": reason = "Saved flag observation; value redacted"
        if kind == "verification" and step["outcome"] == "Accepted by the platform": reason = "Explicit platform acceptance"
        if kind == "missing": reason = step["title"] + ": " + MISSING
        if story["include"] and not reason: reason = story["badge"]
        step["milestone"] = reason
        if reason:
            milestones.append(step["id"])
    verified = any(s["kind"] == "verification" and s["outcome"] == "Accepted by the platform" for s in steps)
    intermediate = sum(bool(s["milestone"]) and s["kind"] in {"hypotheses", "experiments", "findings", "event", "task_result", "notes"} for s in steps)
    return {"step_ids": milestones, "verification_recorded": verified,
            "intermediate_milestones": intermediate,
            "status": "Verification recorded" if verified else "Path incomplete · Verification not recorded",
            "description": "Includes saved work and outcomes. Failed or inconclusive steps are not confirmed breakthroughs."}, task_contexts


class MethodologyStore:
    def __init__(self, root=None):
        self.root = Path(root or workspace_root()).resolve()

    def inside(self, path):
        path = Path(path)
        try:
            if path.is_symlink() or not path.resolve().is_relative_to(self.root):
                return None
            return path.resolve()
        except (OSError, ValueError):
            return None

    def json(self, path, default=None):
        path = self.inside(path)
        try:
            if path and path.is_file() and path.stat().st_size <= 16 * 1024 * 1024:
                return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        return {} if default is None else default

    def children(self, path):
        try:
            return sorted(path.iterdir(), key=lambda child: child.name)
        except OSError:
            return []

    def registry(self):
        entries = {}
        for kind, filename in [("challenge", "htb_auth/challenges_catalog.json"), ("machine", "htb_machine_catalog_page1.json"), ("machine", "htb_free_active_machines.json")]:
            data = self.json(self.root / filename, [])
            if isinstance(data, dict):
                data = data.get("data", [])
            if not isinstance(data, list):
                continue
            for item in data:
                if not isinstance(item, dict) or not str(item.get("id", "")).isdigit():
                    continue
                key = f"{kind}-{item['id']}"
                entries[key] = dict(key=key, id=item["id"], kind=kind, name=item.get("name") or key,
                    category=item.get("category_name") or item.get("os") or MISSING,
                    difficulty=item.get("difficultyText") or item.get("difficulty") or MISSING,
                    catalog_completed=bool(item.get("is_owned") or item.get("authUserInRootOwns")), folders=[])
        for folder, kind in [("labs", "challenge"), ("runs", "challenge"), ("machine_labs", "machine")]:
            parent = self.root / folder
            if not parent.is_dir():
                continue
            for path in self.children(parent):
                match = re.fullmatch(r"(.+)-(\d+)", path.name)
                if not match or not path.is_dir() or not self.inside(path):
                    continue
                key = f"{kind}-{match[2]}"
                item = entries.setdefault(key, dict(key=key, id=int(match[2]), kind=kind,
                    name=match[1].replace("-", " ").title(), category=MISSING, difficulty=MISSING,
                    catalog_completed=False, folders=[]))
                if path not in item["folders"]:
                    item["folders"].append(path)
        summary = self.json(self.root / "catalog.json")
        solved = summary.get("solved_ids", []) if isinstance(summary, dict) else []
        solved = solved if isinstance(solved, list) else []
        for entry in entries.values():
            if entry["kind"] == "challenge" and entry["id"] in solved:
                entry["catalog_completed"] = True
        return entries

    def attempts(self, entry):
        attempts = {}
        notes = []
        for folder in entry["folders"]:
            note = folder / "SOLUTION.md"
            if self.inside(note) and note.is_file():
                notes.append(note)
            children = self.children(folder)
            for run in children:
                if run.is_dir() and self.inside(run) and ((run / "graph.db").is_file() or (run / "report.json").is_file()):
                    attempts.setdefault(str(run.resolve()), {"path": run.resolve(), "summaries": []})
            files = [f for f in children if f.suffix == ".json" and (f.name.startswith("last_attempt") or f.name.startswith("BATCH_RESULT_"))]
            if not any(f.name.startswith("BATCH_RESULT_") for f in files):
                files += [f for f in children if f.name == "LATEST_BATCH_RESULT.json"]
            for file in files:
                data = self.json(file)
                if not isinstance(data, dict):
                    continue
                recorded_dir = data.get("run_dir")
                candidate = Path(recorded_dir if isinstance(recorded_dir, str) else "")
                if not candidate.is_absolute():
                    candidate = self.root / candidate
                run = self.inside(candidate) if isinstance(recorded_dir, str) and recorded_dir else None
                group = str(run) if run and run.is_dir() else str(file.resolve())
                attempt = attempts.setdefault(group, {"path": run if run and run.is_dir() else None, "summaries": []})
                attempt["summaries"].append((file, data))
                for name in ("name", "category", "difficulty"):
                    if data.get(name):
                        entry[name] = data[name]
        if notes:
            attempts["notes"] = {"path": None, "summaries": [], "notes": notes}
        for group, item in attempts.items():
            item["key"] = hashlib.sha256(group.encode()).hexdigest()[:20]
            item["label"] = item["path"].name if item["path"] else "Saved notes" if item.get("notes") else item["summaries"][0][0].stem
        # Stable ordering uses recorded summary timestamps, never filesystem mtime.
        return sorted(attempts.values(), key=lambda a: (bool(a.get("notes")), max((stamp(s.get("timestamp")) or 0 for _, s in a["summaries"]), default=0), a["label"]))

    def catalog(self):
        items = []
        for entry in self.registry().values():
            attempts = self.attempts(entry)
            summaries = [data for attempt in attempts for _, data in attempt.get("summaries", [])]
            # Saved completion is distinct from the per-attempt verification trail.
            saved_solved = entry["catalog_completed"] or any(
                data.get("solved") is True if entry["kind"] == "challenge" else data.get("root_owned") is True
                for data in summaries)
            items.append({k: v for k, v in entry.items() if k != "folders"} | {
                "saved_solved": saved_solved,
                "attempts": len(attempts), "has_records": bool(attempts),
                "attempt_list": [{"key": a["key"], "label": a["label"], "notes_only": bool(a.get("notes"))} for a in attempts]})
        items.sort(key=lambda item: (not item["has_records"], str(item["name"]).lower(), item["key"]))
        return {"items": items, "workspace_available": self.root.is_dir(), "recorded": sum(i["has_records"] for i in items), "total": len(items)}

    def tables(self, file, names, warnings):
        file = self.inside(file)
        if not file or not file.is_file():
            return {}
        wal = self.inside(file.with_name(file.name + "-wal"))

        def version(path):
            try:
                stat = path.stat() if path else None
                return (stat.st_ino, stat.st_size, stat.st_mtime_ns) if stat else None
            except FileNotFoundError:
                return None

        try:
            # SQLite can create a shared-memory sidecar even with mode=ro. Open
            # only a stable copy, including its WAL, so the original stays untouched.
            with tempfile.TemporaryDirectory(prefix="rek-methodology-") as temporary:
                snapshot = Path(temporary) / "records.db"
                snapshot_wal = snapshot.with_name("records.db-wal")
                for attempt in range(2):
                    before = (version(file), version(wal))
                    shutil.copyfile(file, snapshot)
                    if before[1]:
                        shutil.copyfile(wal, snapshot_wal)
                    else:
                        snapshot_wal.unlink(missing_ok=True)
                    if before == (version(file), version(wal)):
                        break
                else:
                    warnings.append(f"{file.name}: source is changing; refresh records after the current write completes.")
                    return {}
                result = {}
                with closing(sqlite3.connect(snapshot.as_uri() + "?mode=ro", uri=True, timeout=1)) as connection:
                    connection.execute("PRAGMA query_only=ON")
                    connection.row_factory = sqlite3.Row
                    for table in names:
                        exists = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
                        if not exists:
                            continue
                        # Table names are internal constants, never request input.
                        values = connection.execute(f'SELECT * FROM "{table}" LIMIT ?', (LIMIT + 1,)).fetchall()
                        if len(values) > LIMIT:
                            warnings.append(f"{table}: showing the first {LIMIT:,} stored rows; more records remain in the source.")
                        result[table] = [dict(row) for row in values[:LIMIT]]
                return result
        except (sqlite3.Error, OSError):
            warnings.append(f"{file.name}: records could not be read; retry after the current write completes.")
            return {}

    def detail(self, key, attempt_key=None):
        entry = self.registry().get(key)
        if not entry:
            raise KeyError("Unknown challenge")
        attempts = self.attempts(entry)
        selected = next((a for a in attempts if a["key"] == attempt_key), None) if attempt_key else next((a for a in reversed(attempts) if not a.get("notes")), attempts[0] if attempts else None)
        if attempt_key and not selected:
            raise KeyError("Unknown recorded attempt")
        steps, warnings, evidence, task_records = [], [], {}, {}
        started = None

        def add(kind, title, when=None, captured=None, rationale=None, next_step=None, outcome=None, file=None, locator=None, raw=None, task=None):
            source = str(file.relative_to(self.root)) if file else None
            identity = f"{source}:{locator}:{kind}:{title if source is None else ''}"
            eid = hashlib.sha256(identity.encode()).hexdigest()[:24]
            reference = {"id": eid, "file": source, "locator": locator} if source else None
            row = dict(id=eid, kind=kind, title=title, timestamp=stamp(when), captured=prose(captured),
                       rationale=prose(rationale), next_step=prose(next_step), outcome=prose(outcome),
                       task_id=task, source=reference)
            if reference:
                evidence[eid] = {"source": reference, "record": safe(raw if raw is not None else captured)}
            steps.append(row)

        if selected and selected["path"]:
            run = selected["path"]
            control = self.tables(run / "control.db", ("runs",), warnings).get("runs", [])
            report = self.json(run / "report.json")
            report = report if isinstance(report, dict) else {}
            if control:
                record = control[0]
                started = stamp(record.get("created"))
                add("start", "Run started", started, {"target": record.get("target", MISSING), "run_id": record.get("id", MISSING)},
                    outcome=record.get("state"), file=run / "control.db", locator=f"runs/{record.get('id')}", raw=record)
            db = run / "graph.db"
            tables = self.tables(db, ("events", "exchanges", "hypotheses", "experiments", "findings", "tasks"), warnings)
            task_rows = tables.get("tasks", [])
            task_file = db
            if not task_rows and isinstance(report.get("tasks"), list):
                task_rows, task_file = report["tasks"], run / "report.json"
            for task in task_rows:
                if not isinstance(task, dict) or task.get("id") is None:
                    continue
                file = str(task_file.relative_to(self.root))
                locator = f"tasks/{task['id']}"
                eid = hashlib.sha256(f"{file}:{locator}:task_context".encode()).hexdigest()[:24]
                source = {"id": eid, "file": file, "locator": locator}
                record = safe({k: decode(task[k]) for k in ("id", "goal", "result", "role", "status", "created", "updated") if k in task})
                task_records[str(task["id"])] = evidence[eid] = {"source": source, "record": record}
                if record.get("result"):
                    add("task_result", "Task outcome", task.get("updated"), captured=record.get("result"),
                        outcome=task.get("status"), file=task_file, locator=locator, raw=record, task=task["id"])
            events = tables.get("events", [])
            for event in events:
                data = decode(event.get("data"))
                data = data if isinstance(data, dict) else {"record": data}
                kind = str(event.get("kind") or "event")
                captured = {k: data[k] for k in data if k not in {"rationale", "next_step", "reasoning", "analysis", "thinking", "chain_of_thought"}}
                source_data = {k: data[k] for k in data if k not in {"reasoning", "analysis", "thinking", "chain_of_thought"}}
                is_start = kind == "engine_start" and not any(s["kind"] == "start" for s in steps)
                if is_start:
                    started = stamp(event.get("created"))
                add("start" if is_start else "event", kind.replace("_", " ").capitalize(), event.get("created"), captured,
                    data.get("rationale"), data.get("next_step"), data.get("status") or data.get("verdict"),
                    db, f"events/{event.get('id')}", {"id": event.get("id"), "kind": kind, "created": event.get("created"), "task_id": event.get("task_id"), "data": source_data}, event.get("task_id"))
            exchanges = tables.get("exchanges", [])
            observed = []
            for exchange in exchanges:
                request = decode(exchange.get("request")); response = decode(exchange.get("response"))
                request = request if isinstance(request, dict) else {"record": request}
                response = response if isinstance(response, dict) else {"record": response}
                captured = {"request": request, "response": response, "tool": exchange.get("tool"), "response_sha256": exchange.get("response_sha256")}
                add("capture", "Recorded exchange", exchange.get("created"), captured,
                    outcome=f"Response status: {response.get('status', MISSING)}", file=db,
                    locator=f"exchanges/{exchange.get('id')}", raw=captured, task=exchange.get("task_id"))
                if FLAG.search(json.dumps(response, ensure_ascii=False)):
                    observed.append(exchange)
            for table, fallback in [("hypotheses", "hypotheses"), ("experiments", "experiments"), ("findings", "findings")]:
                rows = tables.get(table, [])
                source = db
                if not rows and isinstance(report.get(fallback), list):
                    rows = report[fallback]; source = run / "report.json"
                for row_index, row in enumerate(rows):
                    if not isinstance(row, dict):
                        continue
                    capture = {k: decode(row[k]) for k in ["statement", "name", "title", "detail", "evidence", "status", "verdict", "verification", "review_note", "evidence_id", "hypothesis_id", "baseline_evidence_id", "test_evidence_id", "control_evidence_id"] if row.get(k) is not None}
                    add(table, {"hypotheses": "Hypothesis recorded", "experiments": "Experiment recorded", "findings": "Finding recorded"}[table],
                        row.get("updated") or row.get("created"), capture, row.get("rationale"), row.get("next_step"), row.get("verdict") or row.get("status"),
                        source, f"{table}/{row.get('id', row_index)}", capture | {"rationale": row.get("rationale"), "next_step": row.get("next_step"), "created": row.get("created"), "updated": row.get("updated")}, row.get("task_id"))
            if observed:
                first = min(observed, key=lambda item: stamp(item.get("created")) or float("inf"))
                add("flag_observed", "First recorded flag observation", first.get("created"),
                    "A flag-shaped value is present in this saved response. Its value is redacted. Earlier unrecorded observations cannot be established.",
                    file=db, locator=f"exchanges/{first.get('id')}", raw={"exchange_id": first.get("id"), "created": first.get("created"), "response_sha256": first.get("response_sha256")}, task=first.get("task_id"))

        for file, summary in selected.get("summaries", []) if selected else []:
            timestamp = summary.get("timestamp")
            if (summary.get("flag") or summary.get("flags")) and not any(s["kind"] == "flag_observed" for s in steps):
                add("flag_observed", "Flag recorded in attempt summary", None,
                    "The saved attempt contains a flag. The first discovery time and supporting exchange are not recorded in this summary.",
                    file=file, locator="flag" if summary.get("flag") else "flags", raw={"flag_present": True, "summary_timestamp": timestamp})
            responses = summary.get("flag_api_responses") or summary.get("submissions") or []
            if isinstance(responses, dict):
                responses = [responses] if any(k in responses for k in ("platform_status", "http_status", "message")) else list(responses.values())
            if not isinstance(responses, list):
                responses = []
            for index, response in enumerate(responses):
                if not isinstance(response, dict):
                    continue
                accepted = accepted_response(response)
                add("verification", "Verification accepted" if accepted else "Submission response recorded",
                    response.get("timestamp") or response.get("created"), response,
                    outcome="Accepted by the platform" if accepted else response.get("message") or MISSING,
                    file=file, locator=f"flag_api_responses/{index}", raw=response | {"summary_timestamp": timestamp})
            if not responses:
                add("summary", "Attempt summary recorded", timestamp,
                    {k: summary.get(k) for k in ["solved", "user_owned", "root_owned", "wall_seconds", "elapsed_s", "flag_submissions", "engine_stopped_cleanly", "engine_error"] if k in summary},
                    file=file, locator="summary", raw={k: v for k, v in summary.items() if k not in {"flag", "flags", "target_url", "ip"}})

        for note in selected.get("notes", []) if selected else []:
            # Keep document notes explicitly undated; do not invent execution or
            # decision links from prose. Code remains in its original source file.
            sections, lines, heading, start, fence = [], [], "Saved notes", 1, None
            try:
                content = note.read_text(encoding="utf-8", errors="replace")
            except OSError:
                warnings.append("Saved notes could not be read; retry after the current write completes.")
                continue
            for number, line in enumerate(content.splitlines(), 1):
                marker = re.match(r"^\s*(`{3,}|~{3,})", line)
                if marker:
                    if fence is None:
                        fence = marker[1]
                        lines.append("[Code block stored in the source document]")
                    elif marker[1][0] == fence[0] and len(marker[1]) >= len(fence):
                        fence = None
                    continue
                if fence: continue
                if re.match(r"^#{1,6}\s", line):
                    if lines: sections.append((heading, start, "\n".join(lines).strip()))
                    heading, start, lines = line.lstrip("# "), number, []
                else: lines.append(line)
            if lines: sections.append((heading, start, "\n".join(lines).strip()))
            for heading, line, text in sections:
                if not text: continue
                add("notes", heading, None, text,
                    outcome="Saved document note; execution timestamp and decision linkage are not recorded.",
                    file=note, locator=f"line/{line}", raw={"heading": heading, "text": text, "line": line})
        if not any(s["kind"] == "start" for s in steps):
            add("start", "Starting context", captured=None)
        if not any(s["kind"] == "flag_observed" for s in steps):
            add("missing", "First flag observation", captured=None)
        if not any(s["kind"] == "verification" and s["outcome"] == "Accepted by the platform" for s in steps):
            add("missing", "Flag verification", captured=None)
        # Python's stable sort preserves source order for equal/unknown timestamps.
        steps.sort(key=lambda s: (0 if s["kind"] == "start" else 1 if s["timestamp"] is not None else 2, s["timestamp"] or 0))
        for index, step in enumerate(steps):
            step["number"] = index + 1
            step["elapsed_seconds"] = step["timestamp"] - started if started is not None and step["timestamp"] is not None and step["timestamp"] >= started else None
        solved_path, task_contexts = present_steps(steps, evidence, task_records)
        return {"challenge": {k: v for k, v in entry.items() if k != "folders"},
                "attempts": [{"key": a["key"], "label": a["label"]} for a in attempts],
                "attempt": selected["key"] if selected else None, "started": started,
                "steps": steps, "warnings": warnings, "evidence": evidence, "solved_path": solved_path, "task_contexts": task_contexts,
                "recorded_steps": sum(bool(s["source"]) for s in steps)}

    def evidence(self, key, attempt_key, evidence_id):
        item = self.detail(key, attempt_key)["evidence"].get(evidence_id)
        if item is None:
            raise KeyError("Unknown source record")
        return item
