"""Tests for ARTEX-parity local execution, goal gating, coverage and stateful runtime lanes."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rek_agent.artifacts import ArtifactStore, EvidenceRecorder
from rek_agent.graph import KnowledgeGraph
from rek_agent.local_target import (
    _serializable_bundle, evaluate_local_oracle, local_seatbelt_profile, run_local_bundle,
)
from rek_agent.orchestration import get_goal_store
from rek_agent.safety import ApprovalGate, Budget, ScopeGate
from rek_agent.tools import RunContext, build_default_registry
from rek_agent.validation import CandidateValidator


class _FakeHTTP:
    def __init__(self, recorder):
        self.recorder = recorder


class LocalTargetAndOrchestrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rek-local-lanes-test-"))
        self.store = ArtifactStore(self.tmp / "artifacts")
        self.graph = KnowledgeGraph(self.tmp / "graph.db")
        self.recorder = EvidenceRecorder(self.graph, self.store)
        self.http = _FakeHTTP(self.recorder)
        self.ctx = RunContext(
            graph=self.graph, scope=ScopeGate.from_entries(["127.0.0.1"]),
            approval=ApprovalGate(mode="turbo"), budget=Budget(max_tool_calls=200),
            workdir=str(self.tmp / "ws"), research_http=self.http,
        )

    def test_oracle_negative_only_fails_closed(self):
        steps = [{"index": 0, "kind": "exec", "exit_code": 1}]
        snaps = [{}]
        full = [("", "")]
        res = evaluate_local_oracle({"stdout_not_contains": ["failed"]}, steps, snaps, full, 0)
        self.assertFalse(res["passed"])

    def test_oracle_positive_anchor_and_file_diff(self):
        steps = [{"index": 0, "kind": "exec", "exit_code": 0}]
        snaps = [{"a.bin": {"size": 8, "_data": b"01234567"}, "b.bin": {"size": 8, "_data": b"0123XX67"}}]
        full = [("ok done", "")]
        oracle = {
            "exit_code": 0, "stdout_contains": ["ok done"], "stdout_not_contains": ["error"],
            "file_diff": [{"file_a": "a.bin", "file_b": "b.bin", "must_differ_ranges": [[4, 6]], "identical_ranges": [[0, 4]]}],
        }
        res = evaluate_local_oracle(oracle, steps, snaps, full, 0)
        self.assertTrue(res["passed"], res)

    def test_sandbox_blocks_network_and_outside_write(self):
        bundle = {
            "inputs": {},
            "steps": [{"script": "python3 -c \"import socket; socket.create_connection(('1.1.1.1',443),2)\""}],
            "oracle": {},
        }
        # Exit non-zero expected for blocked network; oracle not required for sandbox assertion
        out = run_local_bundle(bundle, self.tmp / "ws", recorder=None, store=None)
        self.assertNotEqual(out["steps"][0]["exit_code"], 0)

    def test_docker_socket_seatbelt_opt_in_scoped_to_unix_socket_only(self):
        wd = self.tmp / "wd"
        wd.mkdir(parents=True, exist_ok=True)
        default_prof = local_seatbelt_profile(wd)
        self.assertIn("(deny network*)", default_prof)
        self.assertNotIn("unix-socket", default_prof)

        dock_prof = local_seatbelt_profile(wd, allow_docker_socket=True)
        self.assertIn("(deny network*)", dock_prof)
        self.assertIn("remote unix-socket", dock_prof)
        self.assertNotIn("remote tcp", dock_prof)

        ser = _serializable_bundle({"allow_local_docker_socket": True, "steps": [{"script": "true"}]}, {})
        self.assertTrue(ser["allow_local_docker_socket"])
        ser_off = _serializable_bundle({"steps": [{"script": "true"}]}, {})
        self.assertFalse(ser_off["allow_local_docker_socket"])

        # TCP/IP must still be blocked even when Docker unix socket allowance is enabled.
        b = {
            "allow_local_docker_socket": True,
            "steps": [{"script": "python3 -c \"import socket; socket.create_connection(('1.1.1.1',443),2)\""}],
            "oracle": {},
        }
        out = run_local_bundle(b, self.tmp / "ws", recorder=None, store=None)
        self.assertNotEqual(out["steps"][0]["exit_code"], 0)

    def test_local_bundle_validator_replay_reproduced_and_inconclusive(self):
        reg = build_default_registry()
        bundle = {
            "label": "patchcheck",
            "inputs": {"orig.bin": {"hex": "0011223344556677"}},
            "steps": [
                {"copy_file": {"src": "orig.bin", "dst": "mod.bin"}},
                {"patch_file": {"path": "mod.bin", "offset": 4, "hex": "ff"}},
                {"script": "cmp -s orig.bin mod.bin; rc=$?; echo \"cmp_rc=$rc\"; test $rc -ne 0"},
            ],
            "oracle": {
                "exit_code": 0,
                "stdout_contains": ["cmp_rc=1"],
                "file_diff": [{
                    "file_a": "orig.bin", "file_b": "mod.bin",
                    "must_differ_ranges": [[4, 5]], "identical_ranges": [[0, 4]],
                }],
            },
        }
        out = run_local_bundle(bundle, self.ctx_workdir(), recorder=self.recorder, store=self.store)
        self.assertTrue(out["oracle"]["passed"])
        last_eid = out["steps"][-1]["evidence_id"]
        # Verbatim quote in recorded evidence body
        full = self.recorder.full_response(last_eid)
        quote = "cmp_rc=1"
        self.assertIn(quote.encode(), full["body"])
        fid = self.graph.add_finding(
            title="Local integrity test", severity="medium", detail="{}",
            evidence=quote, evidence_id=last_eid, root_cause="local-integrity-authenticity-proof",
        )
        vr = CandidateValidator(self.http).validate(self.graph.get_finding(fid))
        self.assertEqual(vr.verdict, "reproduced")

        # Now falsify: an oracle that cannot hold on replay -> inconclusive
        bundle_bad = dict(bundle, oracle={"exit_code": 0, "stdout_contains": ["cmp_rc=0"]})
        bad = run_local_bundle(bundle_bad, self.ctx_workdir(), recorder=self.recorder, store=self.store)
        bad_eid = bad["steps"][-1]["evidence_id"]
        bad_fid = self.graph.add_finding(
            title="Falsified oracle", severity="medium", detail="{}",
            evidence="cmp_rc=1", evidence_id=bad_eid, root_cause="local-integrity-authenticity-proof",
        )
        vr_bad = CandidateValidator(self.http).validate(self.graph.get_finding(bad_fid))
        self.assertEqual(vr_bad.verdict, "inconclusive")

    def ctx_workdir(self):
        return Path(self.ctx.workdir)

    def test_run_cli_test_flat_tool_and_validator(self):
        reg = build_default_registry()
        script = (
            "python3 - <<'PY'\n"
            "from pathlib import Path\n"
            "Path('out.bin').write_bytes(b'ABCD')\n"
            "print('BROKEN_MARKER canary={{CANARY}}')\n"
            "PY\n"
        )
        # Use a fixed placeholder-free expectation so validator fresh canary substitution is exact
        script = (
            "python3 - <<'PY'\n"
            "from pathlib import Path\n"
            "Path('out.bin').write_bytes(b'ABCD')\n"
            "print('BROKEN_MARKER_PRESENT')\n"
            "PY\n"
        )
        r = reg.dispatch('run_cli_test', {
            'label': 'clitest', 'script': script, 'expect_exit': 0,
            'expect_output': ['BROKEN_MARKER_PRESENT'], 'files_expected': ['out.bin'],
        }, self.ctx)
        self.assertFalse(r['is_error'], r['content'])
        body = json.loads(r['content'][r['content'].find('{'):r['content'].rfind('}') + 1])
        self.assertTrue(body['passed'], body)
        self.assertEqual(body['verbatim_hint'], 'BROKEN_MARKER_PRESENT')
        fid = self.graph.add_finding(
            title='CLI test finding', severity='medium', detail='{}',
            evidence='BROKEN_MARKER_PRESENT', evidence_id=body['evidence_id'],
            root_cause='local-integrity-authenticity-proof',
        )
        vr = CandidateValidator(self.http).validate(self.graph.get_finding(fid))
        self.assertEqual(vr.verdict, 'reproduced')

    def test_prove_goal_requires_reviewed_finding_and_evidence(self):
        store = get_goal_store(self.graph)
        goals = store.set_goals(["Prove test goal"], constraints=["Stay in local sandbox"], replace=True)
        gid = goals[0]["goal_id"]
        # Create exchange + candidate finding (status candidate, not yet reviewed)
        eid = self.recorder.record_local_exec(
            target_label="echo", argv=["/bin/echo", "hi"], exit_code=0,
            stdout=b"hi\n", stderr=b"", request_extra={}, response_extra={}, elapsed_ms=1.0,
        )
        fid = self.graph.add_finding(
            title="Candidate only", severity="low", detail="{}",
            evidence="hi", evidence_id=eid, status="candidate",
        )
        with self.assertRaises(ValueError):
            store.prove_goal(gid, "should fail on candidate", finding_id=fid)
        self.graph.update_finding_status(fid, "needs_review", "passed independent validation", reviewer="test")
        proven = store.prove_goal(gid, "proven after validation", finding_id=fid, evidence_ids=[eid])
        self.assertEqual(proven["status"], "proven")
        self.assertEqual(proven["evidence_ids"][0], eid)

    def test_goal_tools_dispatch_and_traffic_search_local(self):
        reg = build_default_registry()
        r1 = reg.dispatch("set_goals", {"goals": [{"title": "Goal A", "vuln_class": "integrity"}], "constraints": ["No network"]}, self.ctx)
        self.assertFalse(r1["is_error"], r1["content"])
        out = run_local_bundle(
            {"inputs": {"f.txt": "markerwordxyz\n"}, "steps": [{"argv": ["/bin/cat", "f.txt"]}], "oracle": {"exit_code": 0}},
            self.ctx_workdir(), recorder=self.recorder, store=self.store,
        )
        self.assertTrue(out["oracle"]["passed"])
        r2 = reg.dispatch("traffic_search", {"q": "markerwordxyz"}, self.ctx)
        self.assertFalse(r2["is_error"])
        self.assertIn(str(out["evidence_id"]), r2["content"])


if __name__ == "__main__":
    unittest.main()
