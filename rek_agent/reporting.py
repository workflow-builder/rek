"""Deterministic JSON/Markdown research reports with redacted evidence views."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Optional

from .artifacts import ArtifactStore
from .graph import KnowledgeGraph


SECRET_VIEW = re.compile(
    r"(?i)(sk_live_[a-z0-9_-]+|AKIA[0-9A-Z]+|AIza[0-9A-Za-z_-]+|gh[pousr]_[0-9A-Za-z]+|"
    r"(?:bearer\s+)[a-z0-9._~+/=-]+)"
)


def redact(text: str) -> str:
    value = str(text or "")
    value = SECRET_VIEW.sub(lambda match: match.group(0)[:8] + "…<redacted>", value)
    value = re.sub(r"(?i)(cookie:\s*)[^\r\n]+", r"\1<redacted>", value)
    return value


class MarkdownReporter:
    def __init__(self, graph: KnowledgeGraph, store: Optional[ArtifactStore] = None):
        self.graph = graph
        self.store = store

    @staticmethod
    def _detail(finding: dict) -> dict:
        raw = finding.get("detail") or ""
        try:
            value = json.loads(raw)
            if isinstance(value, dict):
                return value
        except (ValueError, TypeError):
            pass
        return {"description": raw}

    def _asset_map(self) -> dict:
        return {asset["id"]: asset for asset in self.graph.list_assets()}

    def build(self, target: str, run_id: str, redacted: bool = True) -> str:
        assets = self._asset_map()
        findings = self.graph.list_findings()
        tasks = self.graph.list_tasks()
        summary = self.graph.summary()
        lines = [
            f"# REK research report — {target}", "",
            f"**Run:** `{run_id}`  ",
            f"**Assets:** {summary['assets']}  ",
            f"**Captured exchanges:** {summary['exchanges']}  ",
            f"**Hypotheses / experiments:** {summary['hypotheses']} / {summary['experiments']}  ",
            f"**Findings:** {summary['findings']}", "",
            "> This document is a research review artifact. Candidates require independent reproduction "
            "and operator verification before disclosure. Redacted views preserve encrypted originals locally.",
            "",
            "## Findings", "",
        ]
        if not findings:
            lines.append("No findings were recorded.")
        for index, finding in enumerate(findings, 1):
            detail = self._detail(finding)
            asset = assets.get(finding.get("asset_id"), {})
            lines.extend([
                f"### {index}. {finding['title']}", "",
                f"**Status:** {finding['status']}  ",
                f"**Severity:** {finding['severity']}  ",
                f"**Asset:** {asset.get('value', 'unlinked')}  ",
                f"**Evidence ID:** {finding.get('evidence_id') or 'unlinked'}  ",
                f"**Verification:** {finding.get('verification', 'unverified')}", "",
                detail.get("description", ""), "",
            ])
            if finding.get("evidence_id"):
                exchange = self.graph.get_exchange(finding["evidence_id"])
                if exchange:
                    request = exchange["request"]
                    response = exchange["response"]
                    lines.extend([
                        "#### Captured evidence", "",
                        f"- Request: `{request.get('method', 'OBSERVE')} {request.get('url', exchange['target'])}`",
                        f"- Response status: `{response.get('status', 'n/a')}`",
                        f"- Exact supporting quote: `{redact(finding['evidence']) if redacted else finding['evidence']}`",
                        "",
                    ])
            reproduction = detail.get("reproduction") or [
                f"Open evidence #{finding['evidence_id']} in the traffic workbench.",
                "Replay the captured request in the authorized context and compare the control response.",
                "Document the observed security impact independently of this draft.",
            ]
            lines.append("#### Reproduction")
            lines.append("")
            for step, value in enumerate(reproduction, 1):
                lines.append(f"{step}. {redact(value) if redacted else value}")
            lines.append("")
            for label, key in (("Impact", "impact"), ("Limitations", "limitations"), ("Remediation", "remediation")):
                value = detail.get(key) or "Not established by the automated research run."
                lines.extend([f"#### {label}", "", redact(value) if redacted else value, ""])
            if finding.get("review_note"):
                lines.extend(["#### Operator review", "", finding["review_note"], ""])
            validation = detail.get("independent_validation")
            if validation:
                lines.extend([
                    "#### Independent validation", "",
                    f"- Verdict: `{validation.get('verdict', 'inconclusive')}`",
                    f"- Baseline evidence: `{validation.get('baseline_evidence_id') or 'n/a'}`",
                    f"- Reproduction evidence: `{validation.get('test_evidence_id') or 'n/a'}`",
                    f"- Control evidence: `{validation.get('control_evidence_id') or 'n/a'}`",
                    "", validation.get("rationale", ""), "",
                ])
            next_step = detail.get("required_next_validation")
            if next_step:
                lines.extend(["#### Next validation step", "", redact(next_step) if redacted else next_step, ""])
        lines.extend(["## Coverage", "", "| Asset | Type | State | Findings |", "| --- | --- | --- | ---: |"])
        for item in self.graph.coverage():
            lines.append(f"| {item['value']} | {item['type']} | {item['state']} | {item['findings']} |")
        lines.extend(["", "## Task outcomes", "", "| Role | Skill | Status | Error / limitation |", "| --- | --- | --- | --- |"])
        for task in tasks:
            lines.append(f"| {task['role']} | {task['skill']} | {task['status']} | {task['error']} |")
        lines.extend([
            "", "## Hypothesis and experiment ledger", "",
            "| Experiment | Hypothesis | Task | Verdict | Baseline / test / control evidence | Next step |",
            "| ---: | ---: | --- | --- | --- | --- |",
        ])
        for item in self.graph.list_experiments():
            evidence = " / ".join(str(item.get(key) or "—") for key in (
                "baseline_evidence_id", "test_evidence_id", "control_evidence_id",
            ))
            rationale = (item.get("next_step") or item.get("rationale") or "").replace("|", "\\|")
            lines.append(
                f"| {item['id']} | {item.get('hypothesis_id') or '—'} | {item['status']} | "
                f"{item.get('verdict') or 'pending'} | {evidence} | {rationale} |"
            )
        lines.append("")
        return "\n".join(lines)

    def write(self, path: str | Path, target: str, run_id: str, redacted: bool = True) -> Path:
        output = Path(path)
        output.parent.mkdir(parents=True, exist_ok=True)
        content = self.build(target, run_id, redacted)
        if output.exists():
            raise ValueError("report output already exists; choose a new file")
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
        return output
