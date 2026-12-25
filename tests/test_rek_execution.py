"""Offline synthetic tests for the real execution SDK.

No test contacts an external target or requires a network. The Docker contract
test uses only an already-present local image, --pull=never, and --network=none.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from rek_agent.execution import (
    BackendUnavailableError,
    DockerExecutor,
    ExecutionEngine,
    ExecutionPolicy,
    ExecutionRequest,
    ExecutionValidationError,
    HostExecutor,
)


PYTHON = sys.executable


class ExecutionFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rek-execution-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.artifacts = self.root / "artifacts"
        self.host = HostExecutor(workspace_root=self.workspace, artifact_root=self.artifacts)

    def request(self, code, **kwargs):
        return ExecutionRequest.from_argv([PYTHON, "-c", code], **kwargs)

    def test_argv_is_never_shell_expanded_and_tool_metadata_is_recorded(self):
        marker = self.workspace / "should-not-exist"
        literal = f"literal; touch {marker}; $HOME $(printf nope)"
        request = self.request(
            "import pathlib, sys; print(sys.argv[1]); pathlib.Path('cwd-marker').write_text('ok')",
            tool_name="synthetic-python",
            tool_version="3.test",
            metadata={"run_id": "run-synthetic", "task_id": "task-7"},
        )
        request = ExecutionRequest.from_argv(request.argv + (literal,), **{
            "tool_name": request.tool_name,
            "tool_version": request.tool_version,
            "metadata": request.metadata,
        })
        result = self.host.run(request)
        self.assertTrue(result.success, result.error)
        self.assertEqual(result.stdout.strip(), literal)
        self.assertFalse(marker.exists())
        self.assertEqual((self.workspace / "cwd-marker").read_text(), "ok")
        self.assertEqual(result.tool_name, "synthetic-python")
        self.assertEqual(result.tool_version, "3.test")
        self.assertEqual(result.executable, str(Path(PYTHON).resolve()))
        self.assertEqual(result.metadata["task_id"], "task-7")
        metadata = json.loads(Path(result.metadata_path).read_text())
        self.assertEqual(metadata["status"], "completed")
        self.assertTrue(metadata["success"])
        self.assertNotIn("env", metadata)  # values are not evidence metadata

    def test_full_shell_is_explicit_and_requires_comprehensive_profile(self):
        request = ExecutionRequest.from_shell("printf 'shell-ok'; printf 'err' >&2")
        with self.assertRaisesRegex(ExecutionValidationError, "comprehensive"):
            self.host.run(request)
        result = self.host.run(request, ExecutionPolicy.comprehensive())
        self.assertTrue(result.success, result.error)
        self.assertEqual(result.stdout, "shell-ok")
        self.assertEqual(result.stderr, "err")
        self.assertEqual(result.argv[:2], ("/bin/sh", "-c"))

    def test_request_and_policy_validation_happens_before_spawn(self):
        with self.assertRaises(ExecutionValidationError):
            ExecutionRequest()
        with self.assertRaises(ExecutionValidationError):
            ExecutionRequest(argv=("printf",), shell_command="printf no")
        with self.assertRaises(ExecutionValidationError):
            ExecutionRequest.from_argv([])
        with self.assertRaises(ExecutionValidationError):
            ExecutionRequest.from_argv("printf implicit-shell")
        with self.assertRaises(ExecutionValidationError):
            ExecutionRequest.from_argv(["bad\x00arg"])
        with self.assertRaises(ExecutionValidationError):
            ExecutionPolicy(timeout_seconds=float("nan"))
        with self.assertRaises(ExecutionValidationError):
            ExecutionPolicy(profile="restricted-forever")
        with self.assertRaises(ExecutionValidationError):
            ExecutionPolicy(max_stdout_bytes=-1)
        with patch("rek_agent.execution.subprocess.Popen") as popen:
            with self.assertRaises(ExecutionValidationError):
                self.host.run(ExecutionRequest.from_shell("printf no"))
            popen.assert_not_called()

    def test_python_node_shell_and_real_binary_use_the_same_argv_contract(self):
        cases = [
            [PYTHON, "-c", "print('python-runtime')"],
            ["/bin/sh", "-c", "printf shell-runtime"],
            ["/bin/echo", "real-binary"],
        ]
        node = shutil.which("node")
        if node:
            cases.append([node, "-e", "process.stdout.write('node-runtime')"])
        for index, argv in enumerate(cases):
            with self.subTest(argv=argv):
                result = self.host.run(ExecutionRequest.from_argv(argv))
                self.assertTrue(result.success, result.error)
                expected = ("python-runtime", "shell-runtime", "real-binary", "node-runtime")[index]
                self.assertIn(expected, result.stdout)

    def test_streaming_caps_memory_but_preserves_hashed_artifacts(self):
        stdout = b"0123456789" * 100
        stderr = b"stderr-stream"
        request = self.request(
            "import os, sys, time; "
            f"os.write(1, {stdout[:20]!r}); sys.stdout.flush(); time.sleep(.08); "
            f"os.write(1, {stdout[20:]!r}); os.write(2, {stderr!r})"
        )
        policy = ExecutionPolicy(max_stdout_bytes=17, max_stderr_bytes=6)
        kinds = []
        streamed = []
        events = list(self.host.stream(request, policy))
        result = events[-1].result
        self.assertIsNotNone(result)
        self.assertTrue(result.success, result.error)
        for event in events:
            kinds.append(event.kind)
            if event.kind == "stdout":
                streamed.append(event.data)
        self.assertEqual(kinds[0], "started")
        self.assertEqual(kinds[-1], "completed")
        self.assertGreaterEqual(len(streamed), 1)
        self.assertEqual(result.stdout.encode("utf-8"), stdout[:17])
        self.assertEqual(result.stderr, stderr[:6].decode())
        self.assertTrue(result.stdout_truncated)
        self.assertTrue(result.stderr_truncated)
        self.assertEqual(result.stdout_bytes, len(stdout))
        self.assertEqual(result.stderr_bytes, len(stderr))
        self.assertEqual(Path(result.stdout_path).read_bytes(), stdout)
        self.assertEqual(Path(result.stderr_path).read_bytes(), stderr)
        self.assertEqual(result.stdout_sha256, hashlib.sha256(stdout).hexdigest())
        self.assertEqual(result.stderr_sha256, hashlib.sha256(stderr).hexdigest())
        self.assertFalse(result.stdout_artifact_truncated)

    def test_artifact_bound_is_per_stream_and_hashed(self):
        result = self.host.run(
            self.request("import os; os.write(1, b'0123456789'); os.write(2, b'abc')"),
            ExecutionPolicy(max_artifact_bytes=4),
        )
        self.assertTrue(result.success, result.error)
        self.assertEqual(Path(result.stdout_path).read_bytes(), b"0123")
        self.assertEqual(Path(result.stderr_path).read_bytes(), b"abc")
        self.assertEqual(result.stdout_bytes, 10)
        self.assertTrue(result.stdout_artifact_truncated)
        self.assertFalse(result.stderr_artifact_truncated)
        self.assertEqual(result.stderr_sha256, hashlib.sha256(b"abc").hexdigest())

    def test_timeout_returns_structured_result_and_kills_process_group(self):
        child_code = "import time; time.sleep(60)"
        request = self.request(
            "import subprocess, sys, time; "
            f"p=subprocess.Popen([{PYTHON!r}, '-c', {child_code!r}]); "
            "print(p.pid, flush=True); time.sleep(60)",
            timeout_seconds=0.25,
        )
        policy = ExecutionPolicy(timeout_seconds=5, termination_grace_seconds=0.1)
        started = time.monotonic()
        result = self.host.run(request, policy)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(result.status, "timed_out")
        self.assertTrue(result.timed_out)
        self.assertFalse(result.success)
        self.assertEqual(result.error.kind, "timeout")
        self.assertTrue(result.error.retryable)
        self.assertIsNotNone(result.exit_code)
        child_pid = int(result.stdout.strip())
        # The group kill must include the synthetic child, not just its parent.
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            self.fail("child process survived process-group timeout")

    def test_cancellation_from_a_live_output_event(self):
        cancel = threading.Event()
        request = self.request(
            "import time; print('ready', flush=True); time.sleep(60)",
            timeout_seconds=20,
        )
        result = None
        started = time.monotonic()
        for event in self.host.stream(request, ExecutionPolicy(termination_grace_seconds=0.1), cancel):
            if event.kind == "stdout" and "ready" in event.data:
                cancel.set()
            if event.result is not None:
                result = event.result
        self.assertLess(time.monotonic() - started, 5)
        self.assertIsNotNone(result)
        self.assertEqual(result.status, "cancelled")
        self.assertTrue(result.cancelled)
        self.assertEqual(result.error.kind, "cancelled")

    def test_closing_a_live_stream_kills_process_and_records_cancellation(self):
        request = self.request(
            "import os, time; print(os.getpid(), flush=True); time.sleep(60)",
            execution_id="closed-stream-fixture",
            timeout_seconds=20,
        )
        stream = self.host.stream(request)
        self.assertEqual(next(stream).kind, "started")
        output = next(stream)
        self.assertEqual(output.kind, "stdout")
        pid = int(output.data.strip())
        stream.close()
        record = json.loads((
            self.artifacts / "closed-stream-fixture" / "result.json"
        ).read_text())
        self.assertEqual(record["status"], "cancelled")
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_pre_cancelled_request_does_not_spawn(self):
        cancel = threading.Event()
        cancel.set()
        with patch("rek_agent.execution.subprocess.Popen") as popen:
            result = self.host.run(self.request("print('must-not-run')"), cancel_event=cancel)
        popen.assert_not_called()
        self.assertEqual(result.status, "cancelled")
        self.assertIsNone(result.exit_code)

    def test_nonzero_spawn_and_stdin_results_are_structured(self):
        failed = self.host.run(self.request("import sys; print('bad'); sys.exit(7)"))
        self.assertEqual(failed.status, "failed")
        self.assertEqual(failed.exit_code, 7)
        self.assertEqual(failed.error.kind, "nonzero_exit")
        self.assertEqual(failed.stdout, "bad\n")

        missing = self.host.run(ExecutionRequest.from_argv(["rek-no-such-binary-for-tests"]))
        self.assertEqual(missing.status, "error")
        self.assertEqual(missing.error.kind, "spawn_error")
        self.assertIsNone(missing.exit_code)
        self.assertEqual(Path(missing.stdout_path).read_bytes(), b"")
        self.assertEqual(Path(missing.stderr_path).read_bytes(), b"")

        received = self.host.run(self.request(
            "import sys; data=sys.stdin.buffer.read(); print(data.decode().upper())",
            stdin=b"synthetic stdin",
        ))
        self.assertTrue(received.success, received.error)
        self.assertEqual(received.stdout, "SYNTHETIC STDIN\n")

    def test_environment_is_minimized_and_explicit_values_are_not_logged(self):
        secret = "synthetic-secret-never-inherit"
        with patch.dict(os.environ, {"REK_EXECUTION_SECRET": secret}, clear=False):
            request = self.request(
                "import json, os; print(json.dumps({"
                "'secret': os.environ.get('REK_EXECUTION_SECRET'), "
                "'explicit': os.environ.get('REK_EXPLICIT'), "
                "'path': bool(os.environ.get('PATH'))}))",
                env={"REK_EXPLICIT": "operator-selected"},
            )
            result = self.host.run(request)
        self.assertTrue(result.success, result.error)
        observed = json.loads(result.stdout)
        self.assertIsNone(observed["secret"])
        self.assertEqual(observed["explicit"], "operator-selected")
        self.assertTrue(observed["path"])
        record = json.loads(Path(result.metadata_path).read_text())
        self.assertNotIn("env", record)
        self.assertEqual(record["metadata"], {})
        self.assertNotIn(secret, Path(result.metadata_path).read_text())

        with patch.dict(os.environ, {"REK_EXECUTION_SECRET": secret}, clear=False):
            inherited = self.host.run(
                self.request("import os; print(os.environ['REK_EXECUTION_SECRET'])"),
                ExecutionPolicy(inherit_environment=True),
            )
        self.assertEqual(inherited.stdout.strip(), secret)

    def test_workdir_is_confined_and_relative_subdirectories_work(self):
        subdir = self.workspace / "nested"
        subdir.mkdir()
        request = self.request(
            "from pathlib import Path; Path('artifact.txt').write_text('bounded')",
            workdir="nested",
        )
        result = self.host.run(request)
        self.assertTrue(result.success, result.error)
        self.assertEqual((subdir / "artifact.txt").read_text(), "bounded")
        with self.assertRaisesRegex(ExecutionValidationError, "escapes"):
            self.host.run(self.request("print('no')", workdir="../"))
        with self.assertRaisesRegex(ExecutionValidationError, "escapes"):
            self.host.run(self.request("print('no')", workdir=self.root))

    def test_without_workspace_each_default_run_gets_fresh_scratch(self):
        isolated = HostExecutor(artifact_root=self.root / "isolated-artifacts")
        code = "import os; print(os.getcwd()); print(os.listdir())"
        first = isolated.run(self.request(code))
        second = isolated.run(self.request(code))
        self.assertTrue(first.success, first.error)
        self.assertTrue(second.success, second.error)
        self.assertNotEqual(first.workdir, second.workdir)
        self.assertIn("[]", first.stdout)
        self.assertIn("[]", second.stdout)

    def test_backend_selection_never_falls_back(self):
        engine = ExecutionEngine(host=self.host)
        docker_request = ExecutionRequest.from_argv([PYTHON, "-c", "print('no')"], backend="docker")
        with self.assertRaises(BackendUnavailableError):
            engine.run(docker_request)
        with self.assertRaises(ExecutionValidationError):
            self.host.run(docker_request)

    def test_duplicate_execution_id_is_rejected(self):
        request = self.request("print('once')", execution_id="repeatable-fixture")
        self.assertTrue(self.host.run(request).success)
        with self.assertRaisesRegex(ExecutionValidationError, "already"):
            self.host.run(request)


class DockerExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rek-docker-execution-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.image = "python:3.12.10-slim-bookworm"

    @staticmethod
    def _docker_ready(image):
        if not shutil.which("docker"):
            return False
        try:
            subprocess.run(
                ["docker", "info", "--format", "{{json .ServerVersion}}"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=5, check=True,
            )
            # Inspect prevents an accidental pull in a test environment without
            # the fixture image. docker run itself also always uses --pull=never.
            subprocess.run(
                ["docker", "image", "inspect", image],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=5, check=True,
            )
            return True
        except (OSError, subprocess.SubprocessError):
            return False

    def test_local_docker_executor_mounts_only_workspace_and_runs_argv(self):
        if not self._docker_ready(self.image):
            self.skipTest("Docker daemon or local synthetic Python image is unavailable")
        executor = DockerExecutor(
            image=self.image,
            workspace_root=self.workspace,
            artifact_root=self.root / "artifacts",
        )
        request = ExecutionRequest.from_argv(
            [
                "python", "-c",
                "import os, pathlib; print(os.environ['REK_CONTAINER_FIXTURE']); "
                "pathlib.Path('from-container.txt').write_text(str(pathlib.Path.cwd()))",
            ],
            backend="docker",
            env={"REK_CONTAINER_FIXTURE": "offline-container"},
            tool_name="python",
            tool_version="3.12",
        )
        result = executor.run(request, ExecutionPolicy(docker_network="none"))
        self.assertTrue(result.success, (result.error, result.stderr))
        self.assertEqual(result.backend, "docker")
        self.assertEqual(result.stdout.strip(), "offline-container")
        self.assertEqual((self.workspace / "from-container.txt").read_text(), "/workspace")
        self.assertEqual(result.backend_metadata["image"], self.image)
        self.assertEqual(result.backend_metadata["network"], "none")
        self.assertEqual(result.tool_version, "3.12")

    def test_docker_cancellation_removes_disposable_container(self):
        if not self._docker_ready(self.image):
            self.skipTest("Docker daemon or local synthetic Python image is unavailable")
        executor = DockerExecutor(
            image=self.image,
            workspace_root=self.workspace,
            artifact_root=self.root / "cancel-artifacts",
        )
        execution_id = "docker-cancel-fixture"
        container = "rek-" + execution_id
        request = ExecutionRequest.from_argv(
            ["python", "-c", "import time; print('ready', flush=True); time.sleep(60)"],
            backend="docker",
            execution_id=execution_id,
            timeout_seconds=20,
        )
        cancel = threading.Event()
        result = None
        try:
            for event in executor.stream(
                request, ExecutionPolicy(termination_grace_seconds=0.1), cancel
            ):
                if event.kind == "stdout" and "ready" in event.data:
                    cancel.set()
                if event.result is not None:
                    result = event.result
            self.assertIsNotNone(result)
            self.assertEqual(result.status, "cancelled")
            inspected = subprocess.run(
                ["docker", "container", "inspect", container],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=5, check=False,
            )
            self.assertNotEqual(inspected.returncode, 0, "cancelled container still exists")
        finally:
            subprocess.run(
                ["docker", "rm", "--force", container],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=5, check=False,
            )

    def test_docker_cli_is_offline_and_secret_values_stay_out_of_argv(self):
        executor = DockerExecutor(
            image=self.image,
            workspace_root=self.workspace,
            artifact_root=self.root / "artifacts",
        )
        request = ExecutionRequest.from_argv(
            ["python", "--version"], backend="docker",
            env={"REK_TEST_TOKEN": "not-on-command-line"},
        )
        prepared = executor._prepare(request, ExecutionPolicy())
        try:
            argv = executor._docker_argv(prepared)
            self.assertIn("--pull=never", argv)
            self.assertIn("none", argv)
            self.assertIn("REK_TEST_TOKEN", argv)
            self.assertNotIn("not-on-command-line", argv)
            self.assertEqual(argv[-2:], ("python", "--version"))
            self.assertLess(argv.index(self.image), argv.index("python"))
        finally:
            # No process was started; only this test's just-created empty record
            # is removed to leave no fixture debris.
            shutil.rmtree(prepared.execution_dir)


if __name__ == "__main__":
    unittest.main()
