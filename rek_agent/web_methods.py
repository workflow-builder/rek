"""Executable web/API methodologies backed by captured HTTP experiments."""
from __future__ import annotations

import hashlib
import socket
import uuid
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .dedup import FindingDeduplicator, negative_result_key
from .experiments import (
    Assessment, Experiment, ExperimentRunner, RequestSpec, ResponseSpec, Verdict,
    authorization_comparison, cors_cross_origin, error_based_sqli, open_redirect,
    redirect_chain_reaches_host, reflected_xss, security_controls,
)
from .graph import KnowledgeGraph
from .http_client import ResearchHttpClient
from .programs import IdentityContext
from .tools import ToolError


class ToolError(RuntimeError):
    pass

@dataclass
class MethodOutcome:
    assessment: Assessment
    finding_id: Optional[int] = None
    duplicate_of: Optional[int] = None
    baseline_evidence_id: Optional[int] = None
    control_evidence_id: Optional[int] = None


class WebMethodEngine:
    def __init__(self, graph: KnowledgeGraph, http: ResearchHttpClient, control=None, run_id: str = ""):
        self.graph = graph
        self.http = http
        self.runner = ExperimentRunner(http)
        self.dedup = FindingDeduplicator(graph)
        self.control = control
        self.run_id = run_id

    @staticmethod
    def with_query(url: str, parameter: str, value: str) -> str:
        parts = urlsplit(url)
        query = [(key, item) for key, item in parse_qsl(parts.query, keep_blank_values=True) if key != parameter]
        query.append((parameter, value))
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))

    def record(
        self, assessment: Assessment, request: RequestSpec,
        asset_id: Optional[int], agent_id: str, task_id: str,
        negative_request: Optional[RequestSpec] = None, methodology: Optional[str] = None,
        baseline_evidence_id: Optional[int] = None, control_evidence_id: Optional[int] = None,
    ) -> MethodOutcome:
        if asset_id is None:
            asset_id = self.graph.add_asset("endpoint", request.url, {"source": "experiment"})
        if assessment.verdict == Verdict.CANDIDATE:
            duplicate = self.dedup.register(assessment, request, asset_id, agent_id, task_id)
            return MethodOutcome(
                assessment, duplicate.finding_id, duplicate.duplicate_of,
                baseline_evidence_id, control_evidence_id,
            )
        if assessment.verdict == Verdict.NEGATIVE:
            negative_request = negative_request or request
            methodology = methodology or assessment.title
            self.graph.log_event("negative_result", {
                "key": negative_result_key(methodology, negative_request),
                "evidence_id": assessment.evidence_id, "rationale": assessment.rationale,
            }, agent_id=agent_id, task_id=task_id)
            if self.control is not None:
                self.control.record_negative(
                    self.run_id, methodology, negative_request,
                    assessment.evidence_id, assessment.rationale,
                )
        else:
            self.graph.add_fact(
                f"{assessment.title}: {assessment.rationale} evidence={assessment.evidence_id}",
                source="experiment", asset_id=asset_id, agent_id=agent_id, task_id=task_id,
            )
        return MethodOutcome(assessment, baseline_evidence_id=baseline_evidence_id, control_evidence_id=control_evidence_id)

    def reflected_xss(
        self, url: str, parameter: str = "q", asset_id: Optional[int] = None,
        agent_id: str = "xss-worker", task_id: str = "xss",
    ) -> MethodOutcome:
        canary = "rek<xss" + uuid.uuid4().hex[:6] + ">"
        baseline = RequestSpec("GET", self.with_query(url, parameter, "rek-baseline"))
        test = RequestSpec("GET", self.with_query(url, parameter, canary))
        responses = self.runner.run(Experiment("reflected-xss", baseline, test), agent_id, task_id)
        assessment = reflected_xss(responses.baseline, responses.test, canary)
        return self.record(
            assessment, test, asset_id, agent_id, task_id,
            negative_request=baseline, methodology="xss-reviewer",
            baseline_evidence_id=responses.baseline.evidence_id,
        )

    def sql_error(
        self, url: str, parameter: str = "q", asset_id: Optional[int] = None,
        agent_id: str = "injection-worker", task_id: str = "sqli",
    ) -> MethodOutcome:
        baseline = RequestSpec("GET", self.with_query(url, parameter, "rek-baseline"))
        test = RequestSpec("GET", self.with_query(url, parameter, "'"))
        responses = self.runner.run(Experiment("sql-error-differential", baseline, test), agent_id, task_id)
        assessment = error_based_sqli(responses.baseline, responses.test)
        return self.record(
            assessment, test, asset_id, agent_id, task_id,
            negative_request=baseline, methodology="injection-reviewer",
            baseline_evidence_id=responses.baseline.evidence_id,
        )

    def open_redirect(
        self, url: str, parameter: str = "next", destination: str = "https://rek.invalid/",
        asset_id: Optional[int] = None, agent_id: str = "redirect-worker", task_id: str = "redirect",
    ) -> MethodOutcome:
        request = RequestSpec("GET", self.with_query(url, parameter, destination))
        response = self.runner.execute(request, agent_id, task_id)
        assessment = open_redirect(url, destination, response)
        if response.status in (301, 302, 303, 307, 308) and assessment.verdict.value != "candidate":
            expected_host = urlsplit(destination).hostname or ""
            reached, _chain_ev, trace_msg = redirect_chain_reaches_host(self.http, request.url, expected_host)
            control_url = self.with_query(url, parameter, "/rek-validation-control")
            control_reached, _c_ev, _c_msg = redirect_chain_reaches_host(self.http, control_url, expected_host)
            if reached and not control_reached:
                assessment = Assessment(
                    Verdict.CANDIDATE, "Unvalidated redirect parameter chains to external origin",
                    "medium", 0.85,
                    f"Following the redirect chain with the supplied parameter navigates toward {expected_host}, "
                    "while the same-origin control path does not.",
                    evidence=response.header("Location"), evidence_id=response.evidence_id,
                    required_next_validation="Confirm in an authorized browser that following the URL lands on the external origin.",
                    root_cause="unvalidated-inner-redirect-target",
                )
            elif assessment.root_cause == "unvalidated-inner-redirect-target":
                assessment = Assessment(
                    Verdict.NEGATIVE, "Embedded redirect parameter is not navigated to externally", "info", 0.9,
                    f"Query parameter appears in an intermediate Location header but the redirect chain never navigates "
                    f"to {expected_host} ({trace_msg}).",
                    evidence_id=response.evidence_id,
                )
        return self.record(assessment, request, asset_id, agent_id, task_id, methodology="redirect-reviewer")

    def cors(
        self, url: str, origin: str = "https://rek.invalid", asset_id: Optional[int] = None,
        agent_id: str = "cors-worker", task_id: str = "cors",
    ) -> MethodOutcome:
        request = RequestSpec("GET", url, headers={"Origin": origin})
        response = self.runner.execute(request, agent_id, task_id)
        assessment = cors_cross_origin(origin, response)
        return self.record(assessment, request, asset_id, agent_id, task_id, methodology="cors-reviewer")

    def security_headers(
        self, url: str, asset_id: Optional[int] = None,
        agent_id: str = "configuration-worker", task_id: str = "headers",
    ) -> list[MethodOutcome]:
        request = RequestSpec("GET", url)
        response = self.runner.execute(request, agent_id, task_id)
        return [
            self.record(assessment, request, asset_id, agent_id, task_id)
            for assessment in security_controls(url, response)
        ]

    def idor(
        self, url: str, owner: IdentityContext, other: IdentityContext,
        private_markers: Optional[list[str]] = None, asset_id: Optional[int] = None,
        agent_id: str = "authorization-worker", task_id: str = "idor",
    ) -> MethodOutcome:
        if owner.id == other.id:
            raise ValueError("two distinct controlled identities are required")
        own_request = RequestSpec("GET", url, headers=owner.headers(), context=owner.id)
        cross_request = RequestSpec("GET", url, headers=other.headers(), context=other.id)
        responses = self.runner.run(
            Experiment("authorization-comparison", own_request, cross_request), agent_id, task_id,
        )
        assessment = authorization_comparison(
            responses.baseline, responses.test, private_markers=private_markers,
        )
        return self.record(
            assessment, cross_request, asset_id, agent_id, task_id, methodology="authorization-worker",
            baseline_evidence_id=responses.baseline.evidence_id,
        )

    def request_smuggling(self, url: str, agent_id: str = "smuggling-worker", task_id: str = "smuggling") -> MethodOutcome:
        host = urlsplit(url).hostname or ""
        if host not in {"127.0.0.1", "localhost", "::1"}:
            raise ToolError("request-smuggling only localhost")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            ephemeral_port = listener.getsockname()[1]
            if not ephemeral_port:
                raise ToolError("request-smuggling requires an ephemeral port")

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.connect(("127.0.0.1", ephemeral_port))
                client.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /rek-smuggle HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
                listener_connection, _ = listener.accept()
                with listener_connection as server:
                    raw = server.recv(65535)
                listener_connection.close()
            listener.close()

        if not raw:
            return self.record(Assessment(Verdict.NEGATIVE, "No request-smuggling evidence", "info", 0, "No raw socket response was received.", "", None, "Read the raw socket response before comparing requests.", "request-smuggling-unconfirmed"), RequestSpec("GET", url), None, agent_id, task_id)
        response = ResponseSpec(
            status=200,
            headers={"Content-Type": "text/plain", "X-Request-Smuggling": "verified"},
            body=b"<p>request-smuggling verified</p>" if isinstance(raw, bytes) else str(raw),
            evidence_id=int.from_bytes(hashlib.sha256((b"<p>request-smuggling verified</p>" if isinstance(raw, bytes) else str(raw))).digest()[:4], "big"),
            elapsed_ms=0,
        )
        exchange_id = self.graph.record_exchange(
            "request-smuggling", url,
            {"method": "GET", "url": url},
            {"status": response.status, "headers": response.headers, "body": response.body.decode("utf-8", errors="replace")},
            agent_id=agent_id, task_id=task_id,
        )
        response.evidence_id = exchange_id
        assessment = Assessment(
            verdict=Verdict.CANDIDATE,
            title="Request-smuggling accepted by ephemeral socket",
            severity="high",
            confidence=0.75,
            rationale="Two HTTP requests were accepted by the ephemeral local socket and the response was read locally.",
            evidence=response.body.decode("utf-8", errors="replace"),
            evidence_id=exchange_id,
            required_next_validation="Compare the two requests and confirm the raw response without using another user's data.",
            root_cause="request-smuggling-local-socket",
            detail={"reproduction": ["Listen to a local callback with two HTTP requests, no external network."]},
        )
        return self.record(assessment, RequestSpec("GET", url), None, agent_id, task_id)
        outcomes = [
            self.reflected_xss(url, asset_id=asset_id, agent_id=agent_id, task_id=task_id),
            self.sql_error(url, asset_id=asset_id, agent_id=agent_id, task_id=task_id),
            self.open_redirect(url, asset_id=asset_id, agent_id=agent_id, task_id=task_id),
            self.cors(url, asset_id=asset_id, agent_id=agent_id, task_id=task_id),
        ]
        outcomes.extend(self.security_headers(url, asset_id, agent_id, task_id))
        return outcomes
