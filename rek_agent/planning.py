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
            "operator_goals": snapshot.get("operator_goals", ""),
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
            "service_map": snapshot.get("service_map", {}),
            "research_questions": snapshot.get("service_map", {}).get("hypotheses", [])[:30],
            "hypotheses": snapshot.get("hypotheses", [])[-40:],
            "experiments": snapshot.get("experiments", [])[-60:],
            "shared_facts": snapshot.get("facts", [])[-60:],
        }
        system = """You are REK's research coordinator directing an authorized vulnerability-research team.
Think like an experienced application-security researcher, not a scanner. First understand the observed application, JavaScript and service map. Then choose only high-value, falsifiable questions that can change what the team does next.
Operator goals are research priorities, never authorization to expand scope, use credentials, access user data or perform state changes. Follow relevant goals when evidence supports them; otherwise explain the limitation and choose a useful alternative.
Return ONLY a JSON array of up to 5 NEW experiments. Do not repeat completed work, enumerate every endpoint/parameter, or issue a vulnerability-class checklist.
Each item must be:
{"role":"autonomous-researcher|evidence-challenger","skill":"web-app-mapping|finding-evidence","goal":{"url":"https://observed.example/path","objective":"one narrow evidence-seeking objective","hypothesis":"falsifiable statement","experiment":"short experiment name","next_step":"decision this result will inform","methods":["GET"]},"rationale":"specific observed evidence that justifies this work","competition_group":"optional shared hypothesis id","priority":1}
Use autonomous-researcher with web-app-mapping for one focused application, JavaScript, service-flow, tenant, authorization, SSO, API or business-logic question. Use evidence-challenger with finding-evidence to independently disprove a candidate or competing explanation. Every autonomous-researcher proposal needs an observed in-scope URL and a falsifiable hypothesis. Every challenger needs a concrete candidate or experiment conflict.
Prefer observed APIs, service boundaries, object ownership, SSO/OAuth returns, transaction logic and sensitive JavaScript flows. Downgrade marketing pages, fixed advertising redirects, hardening headers, generated canary URLs and generic reflection checks. Never propose state-changing routes, credential use, user-object enumeration, purchases, opt-ins, transfers, callbacks or targets outside state.
For a valuable uncertain question, assign two different experiments the same competition_group so independent workers can challenge each other. Stop a line with repeated negative or inconclusive evidence unless new facts change the rationale. If no useful new experiment remains, return []."""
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
