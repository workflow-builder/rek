"""Optional LLM research planner producing validated engine intents."""
from __future__ import annotations

import json
from typing import Optional

from .providers import LLMClient, user_text


class ModelPlanner:
    def __init__(self, client: Optional[LLMClient] = None):
        self.client = client or LLMClient()

    def propose(self, engine) -> list[dict]:
        snapshot = engine.snapshot()
        state = {
            "target": snapshot["target"],
            "assets": snapshot["assets"][:60],
            "coverage": snapshot["coverage"][:60],
            "tasks": [
                {
                    "role": task["role"], "skill": task["skill"], "status": task["status"],
                    "goal": task.get("goal", "")[:1000], "result": task.get("result", "")[:800],
                }
                for task in snapshot["tasks"][:80]
            ],
            "findings": [
                {
                    "id": finding["id"], "title": finding["title"], "status": finding["status"],
                    "root_cause": finding.get("root_cause"), "evidence_id": finding.get("evidence_id"),
                }
                for finding in snapshot["findings"][:30]
            ],
            "hypotheses": snapshot.get("hypotheses", [])[-40:],
            "experiments": snapshot.get("experiments", [])[-60:],
            "shared_facts": snapshot.get("facts", [])[-60:],
        }
        system = """You are REK's research coordinator directing an authorized vulnerability-research team.
Propose up to 5 NEW, evidence-justified experiments from the supplied shared state. Do not run a checklist or repeat completed work.
Return ONLY a JSON array. Each item must be:
{"role":"autonomous-researcher|evidence-challenger|xss-reviewer|injection-reviewer|redirect-reviewer|cors-reviewer|misconfiguration-analyst|authorization-worker","skill":"methodology-name","goal":{"url":"https://scoped.example/path","parameter":"q","objective":"specific research objective","hypothesis":"falsifiable statement","experiment":"short experiment name","next_step":"decision after this result"},"rationale":"short evidence-based reason","competition_group":"optional shared hypothesis id","priority":1}
Use autonomous-researcher with skill web-app-mapping for open-ended investigation of an observed application, route, script, or hypothesis. Use evidence-challenger with skill finding-evidence to independently disprove a candidate or competing hypothesis. Other roles must use their existing methodology skill from prior tasks.
Give each autonomous worker one narrow objective and enough context to finish independently; workers start with fresh contexts. For a valuable uncertain hypothesis, assign two different experiments the same competition_group so their results can challenge each other.
Prefer high-value application logic, tenant/authorization boundaries, SSO flows and observed APIs over generic headers or marketing pages. Prioritize untested assets and contradictions in prior experiments; terminate lines with repeated negative or inconclusive results.
Use only targets and identity IDs present in state. Do not include commands, credentials, customer data, callbacks or targets outside the supplied state. Do not invent a vulnerability. If no useful new experiment remains, return []."""
        response = self.client.chat(system, [user_text(json.dumps(state, default=str))], [])
        text = response.text.strip()
        if text.startswith("```"):
            text = text.strip("`")
            if text.startswith("json"):
                text = text[4:].strip()
        try:
            value = json.loads(text)
        except ValueError as exc:
            raise ValueError("model planner returned non-JSON output") from exc
        if isinstance(value, dict):
            value = value.get("intents", [])
        if not isinstance(value, list):
            raise ValueError("model planner must return a JSON array")
        proposals = []
        for item in value[:5]:
            if not isinstance(item, dict) or not isinstance(item.get("goal"), dict):
                raise ValueError("invalid planner intent")
            proposals.append({
                "role": item["role"], "skill": item.get("skill", item["role"]),
                "goal": item["goal"], "priority": float(item.get("priority", 10)),
                "rationale": str(item.get("rationale", ""))[:1000],
                "competition_group": str(item.get("competition_group", ""))[:120],
            })
        return proposals
