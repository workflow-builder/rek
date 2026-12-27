"""Bounded offensive verifiers: auth-matrix, race window and timing differential.

These mirror ARTEX's authMatrix / raceHTTP / verifyTiming tools, but every
request flows through REK's scoped, evidence-capturing HTTP client and stays
inside strict bounds. Nothing here is destructive: requests are the same reads
the structured experiments already perform, only arranged to expose
authorization gaps, race windows and timing side channels.
"""
from __future__ import annotations

import statistics
import time
from concurrent.futures import ThreadPoolExecutor

from .experiments import RequestSpec
from .http_client import HttpRequest, ResearchHttpClient


class AuthMatrix:
    """Cross-identity authorization diffing across one or more routes.

    For each route and each non-owner identity, the owner's response is compared
    with the other identity's response for the same request. A successful
    cross-identity read of owner-private content is an access-control candidate;
    this delegates the verdict to the deterministic ``idor`` method so evidence
    and deduplication stay consistent.
    """

    def __init__(self, web_methods, identities):
        self.web = web_methods
        self.identities = list(identities or [])

    def run(self, urls, private_markers=None, agent_id="auth-matrix", task_id="auth-matrix", max_cells=24) -> dict:
        if len(self.identities) < 2:
            raise ValueError("auth-matrix requires at least two operator-owned identities")
        if isinstance(urls, str):
            urls = [urls]
        urls = [u for u in (urls or []) if u][:12]
        if not urls:
            raise ValueError("at least one in-scope URL is required")
        owner = self.identities[0]
        others = self.identities[1:]
        cells = []
        candidates = 0
        for url in urls:
            for other in others:
                if len(cells) >= max_cells:
                    break
                outcome = self.web.idor(
                    url, owner, other, private_markers=private_markers,
                    agent_id=agent_id, task_id=task_id,
                )
                verdict = outcome.assessment.verdict.value
                if verdict == "candidate":
                    candidates += 1
                cells.append({
                    "url": url, "owner": owner.id, "other": other.id,
                    "verdict": verdict, "finding_id": outcome.finding_id,
                    "evidence_id": outcome.assessment.evidence_id,
                    "rationale": outcome.assessment.rationale[:240],
                })
        return {
            "method": "auth-matrix", "owner": owner.id,
            "identities": [i.id for i in self.identities],
            "cells": cells, "candidate_cells": candidates,
            "note": "A candidate cell means one identity read another's private content. Operator verification is still required.",
        }


def _elapsed(http: ResearchHttpClient, method: str, url: str, headers, body, agent_id, task_id):
    response = http.request(
        HttpRequest(method, url, headers=headers or {}, body=body or b"", follow_redirects=False),
        agent_id=agent_id, task_id=task_id,
    )
    return response


def race_probe(http: ResearchHttpClient, url: str, method: str = "GET", headers=None,
               body: bytes = b"", count: int = 8, agent_id: str = "race-worker",
               task_id: str = "race") -> dict:
    """Fire N identical requests concurrently and report outcome divergence.

    Divergent status codes or bodies under concurrency are a race-condition
    signal (e.g. limit bypass, double-spend). This only repeats one bounded
    request; it never mutates beyond what that single request already does.
    """
    count = max(2, min(int(count), 20))
    first = _elapsed(http, method, url, headers, body, agent_id, task_id)

    def once(_):
        try:
            r = _elapsed(http, method, url, headers, body, agent_id, task_id)
            return r.status, r.evidence_id, len(r.body)
        except Exception as exc:  # noqa: BLE001 - record, do not crash the batch
            return 0, None, str(exc)

    with ThreadPoolExecutor(max_workers=min(count, 10), thread_name_prefix="rek-race") as pool:
        results = list(pool.map(once, range(count)))
    statuses = {}
    lengths = set()
    evidence = [first.evidence_id]
    for status, ev, length in results:
        statuses[status] = statuses.get(status, 0) + 1
        if isinstance(length, int):
            lengths.add(length)
        if ev is not None:
            evidence.append(ev)
    diverged = len(statuses) > 1 or len(lengths) > 1
    return {
        "method": "race-probe", "url": url, "requests": count + 1,
        "status_distribution": {str(k): v for k, v in statuses.items()},
        "distinct_body_lengths": sorted(lengths),
        "diverged": diverged,
        "evidence_ids": evidence[:12],
        "verdict": "observation" if diverged else "negative",
        "note": (
            "Divergent outcomes under concurrency suggest a race window; reproduce and confirm the state change."
            if diverged else "No divergence observed across the concurrent window."
        ),
    }


def timing_probe(http: ResearchHttpClient, baseline_url: str, test_url: str,
                 samples: int = 5, headers=None, agent_id: str = "timing-worker",
                 task_id: str = "timing") -> dict:
    """Median timing differential between a baseline and a test URL.

    A consistent, large delta is a timing side-channel signal (blind SQLi,
    user-enumeration, auth oracles). Bounded to a few samples each.
    """
    samples = max(2, min(int(samples), 8))

    def gather(url):
        times = []
        last = None
        for _ in range(samples):
            r = _elapsed(http, "GET", url, headers, b"", agent_id, task_id)
            times.append(r.elapsed_ms)
            last = r.evidence_id
        return times, last

    base_times, base_ev = gather(baseline_url)
    test_times, test_ev = gather(test_url)
    base_med = statistics.median(base_times)
    test_med = statistics.median(test_times)
    delta = test_med - base_med
    significant = abs(delta) >= max(250.0, base_med * 0.5) and test_med > base_med
    return {
        "method": "timing-probe",
        "baseline_url": baseline_url, "test_url": test_url, "samples": samples,
        "baseline_median_ms": round(base_med, 1), "test_median_ms": round(test_med, 1),
        "delta_ms": round(delta, 1), "significant": significant,
        "baseline_evidence_id": base_ev, "test_evidence_id": test_ev,
        "verdict": "observation" if significant else "negative",
        "note": (
            "A consistent positive delta suggests a timing side channel; confirm with more samples and a control."
            if significant else "No significant timing differential at this sample size."
        ),
    }
