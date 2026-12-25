"""Exact duplicate links and operator-visible root-cause clusters."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from .experiments import Assessment, RequestSpec, root_cause_fingerprint
from .graph import KnowledgeGraph


@dataclass(frozen=True)
class DuplicateMatch:
    finding_id: int
    duplicate_of: int
    score: float
    reason: str


class FindingDeduplicator:
    def __init__(self, graph: KnowledgeGraph):
        self.graph = graph

    def register(
        self, assessment: Assessment, request: RequestSpec, asset_id: Optional[int],
        agent_id: str, task_id: str,
    ) -> DuplicateMatch:
        root = assessment.root_cause or assessment.title
        fingerprint = root_cause_fingerprint(root, request)
        with self.graph._lock:
            existing = self.graph.db.execute(
                "SELECT id FROM findings WHERE fingerprint=? AND status NOT IN ('rejected','duplicate') "
                "ORDER BY id LIMIT 1", (fingerprint,),
            ).fetchone()
            duplicate_of = int(existing["id"]) if existing else None
            finding_id = self.graph.add_finding(
                title=assessment.title, severity=assessment.severity,
                detail=assessment.finding_detail(), evidence=assessment.evidence,
                evidence_id=assessment.evidence_id, asset_id=asset_id,
                status="duplicate" if duplicate_of else "candidate",
                agent_id=agent_id, task_id=task_id, fingerprint=fingerprint,
                root_cause=root, duplicate_of=duplicate_of, confidence=assessment.confidence,
            )
        if duplicate_of:
            self.graph.log_event("duplicate_candidate", {
                "finding_id": finding_id, "duplicate_of": duplicate_of,
                "fingerprint": fingerprint, "reason": "exact root-cause fingerprint",
            }, agent_id=agent_id, task_id=task_id)
        return DuplicateMatch(
            finding_id, duplicate_of or finding_id, 1.0 if duplicate_of else 0,
            "exact root-cause fingerprint" if duplicate_of else "new candidate",
        )

    def clusters(self) -> list[dict]:
        groups = {}
        for finding in self.graph.list_findings():
            key = finding.get("root_cause") or "unclassified"
            groups.setdefault(key, []).append(finding)
        clusters = []
        for root, findings in groups.items():
            if len(findings) < 2:
                continue
            clusters.append({
                "root_cause": root,
                "finding_ids": [finding["id"] for finding in findings],
                "assets": sorted({
                    finding.get("asset_id") for finding in findings if finding.get("asset_id") is not None
                }),
                "score": round(min(0.95, 0.5 + len(findings) * 0.1), 2),
                "reason": "Shared vulnerability/root-cause label; operator review is required before merging distinct impacts.",
            })
        return sorted(clusters, key=lambda item: item["score"], reverse=True)


def negative_result_key(methodology: str, request: RequestSpec) -> str:
    raw = f"{methodology}:{request.fingerprint(include_values=True)}"
    return hashlib.sha256(raw.encode()).hexdigest()
