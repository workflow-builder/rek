"""Deterministic offline benchmark for class-specific research validators."""
from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path

from .artifacts import ArtifactStore
from .class_validation import ClassValidator
from .graph import KnowledgeGraph
from .http_client import ResearchHttpClient
from .safety import NoiseGovernor, ScopeGate
from .web_methods import WebMethodEngine


CASES = (
    ("command_error", True),
    ("template_injection", True),
    ("xxe", False),
    ("csrf", False),
    ("cache", True),
    ("upload", False),
    ("smuggling", True),
)


def run_benchmark() -> dict:
    started = time.monotonic()
    tp = fp = fn = tn = 0
    details = []
    with tempfile.TemporaryDirectory(prefix="rek-benchmark-") as directory:
        root = Path(directory)
        graph = KnowledgeGraph(root / "graph.db")
        try:
            http = ResearchHttpClient(
                graph, ScopeGate.from_entries(["127.0.0.1"]),
                ArtifactStore(root / "artifacts"),
                NoiseGovernor("aggressive", requests_per_second=1_000_000, max_requests=20),
            )
            validator = ClassValidator(WebMethodEngine(graph, http), live=False)
            for kind, expected in CASES:
                result = getattr(validator, kind)({}, {"url": f"http://127.0.0.1/{kind}"})
                actual = result.verdict == "candidate"
                if expected and actual:
                    tp += 1
                    outcome = "true_positive"
                elif not expected and actual:
                    fp += 1
                    outcome = "false_positive"
                elif expected and not actual:
                    fn += 1
                    outcome = "false_negative"
                else:
                    tn += 1
                    outcome = "true_negative"
                details.append({
                    "kind": kind, "expected_candidate": expected,
                    "verdict": result.verdict, "outcome": outcome,
                    "test_evidence_id": result.test_evidence_id,
                })
        finally:
            graph.close()
    total = tp + fp + fn + tn
    return {
        "schema_version": 1,
        "suite": "offline-class-fixtures",
        "network": "synthetic-only; request-smuggling uses loopback ephemeral sockets",
        "true_positives": tp, "false_positives": fp,
        "false_negatives": fn, "true_negatives": tn,
        "precision": round(tp / (tp + fp), 4) if tp + fp else 1.0,
        "recall": round(tp / (tp + fn), 4) if tp + fn else 1.0,
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "duration_seconds": round(time.monotonic() - started, 4),
        "cases": details,
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
