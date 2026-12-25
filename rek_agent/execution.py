"""Real, model-independent command execution for REK research workers.

The default interface is an argv sequence and *never* implicitly invokes a
shell.  A shell string is a separate, explicit request and requires the
``comprehensive`` profile.  This is a usability boundary, not a sandbox: argv
can still name shells, runtimes, compilers, or arbitrary installed binaries.

Host execution is the default backend.  Docker execution requires both a
``DockerExecutor`` and ``ExecutionRequest(backend="docker")``; there is no
implicit image pull or fallback to the host.  Both backends produce the same
structured result, stream stdout/stderr, cap in-memory output, and preserve
bounded binary artifacts with hashes.

Environment inheritance is allowlist-based.  Secrets must be deliberately
passed through ``ExecutionRequest.env`` (or full inheritance must be explicitly
enabled for a host run), and environment values are never included in result
metadata.  Callers remain responsible for target scope and engagement policy.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import queue
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Callable, Dict, Iterator, Mapping, Optional, Sequence, Tuple, Union


DEFAULT_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "WINDIR",
    "PATHEXT",
)
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ExecutionError(RuntimeError):
    """Base class for SDK configuration and orchestration errors."""


class ExecutionValidationError(ExecutionError, ValueError):
    """The request or policy is invalid and no process was started."""


class BackendUnavailableError(ExecutionError):
    """The explicitly selected backend has not been configured."""


@dataclass(frozen=True)
class ExecutionPolicy:
    """Per-engagement execution controls; it does not reduce REK's capabilities."""

    profile: str = "standard"  # standard | comprehensive
    timeout_seconds: Optional[float] = 120.0
    max_stdout_bytes: int = 64 * 1024
    max_stderr_bytes: int = 64 * 1024
    # Per-stream disk bound. None is an explicit unlimited-artifact opt-in.
    max_artifact_bytes: Optional[int] = 16 * 1024 * 1024
    termination_grace_seconds: float = 1.0
    env_allowlist: Tuple[str, ...] = DEFAULT_ENV_ALLOWLIST
    inherit_environment: bool = False
    shell_executable: str = "/bin/sh"
    # Docker defaults are safe for offline fixtures. Research profiles can
    # deliberately select another network and appropriate resource budgets.
    docker_network: str = "none"
    docker_memory: Optional[str] = "512m"
    docker_cpus: Optional[float] = 1.0
    docker_pids_limit: Optional[int] = 256

    def __post_init__(self) -> None:
        if self.profile not in {"standard", "comprehensive"}:
            raise ExecutionValidationError("profile must be 'standard' or 'comprehensive'")
        _validate_timeout(self.timeout_seconds, "policy timeout_seconds")
        for name in ("max_stdout_bytes", "max_stderr_bytes"):
            _validate_nonnegative_int(getattr(self, name), name)
        if self.max_artifact_bytes is not None:
            _validate_nonnegative_int(self.max_artifact_bytes, "max_artifact_bytes")
        if (
            isinstance(self.termination_grace_seconds, bool)
            or not isinstance(self.termination_grace_seconds, (int, float))
            or not math.isfinite(self.termination_grace_seconds)
            or self.termination_grace_seconds < 0
        ):
            raise ExecutionValidationError("termination_grace_seconds must be finite and non-negative")
        object.__setattr__(self, "env_allowlist", tuple(self.env_allowlist))
        for key in self.env_allowlist:
            _validate_env_entry(key, "")
        if not isinstance(self.shell_executable, str) or not self.shell_executable.strip():
            raise ExecutionValidationError("shell_executable is required")
        if "\x00" in self.shell_executable:
            raise ExecutionValidationError("shell_executable contains a NUL byte")
        if not isinstance(self.docker_network, str) or not self.docker_network.strip():
            raise ExecutionValidationError("docker_network is required (use 'none' for offline runs)")
        if self.docker_memory is not None and (
            not isinstance(self.docker_memory, str)
            or not self.docker_memory.strip()
            or "\x00" in self.docker_memory
        ):
            raise ExecutionValidationError("docker_memory must be a non-empty string or None")
        if self.docker_cpus is not None and (
            isinstance(self.docker_cpus, bool)
            or not isinstance(self.docker_cpus, (int, float))
            or not math.isfinite(self.docker_cpus)
            or self.docker_cpus <= 0
        ):
            raise ExecutionValidationError("docker_cpus must be finite and positive or None")
        if self.docker_pids_limit is not None:
            if (
                isinstance(self.docker_pids_limit, bool)
                or not isinstance(self.docker_pids_limit, int)
                or self.docker_pids_limit < 1
            ):
                raise ExecutionValidationError("docker_pids_limit must be a positive integer or None")

    @property
    def allows_shell_command(self) -> bool:
        return self.profile == "comprehensive"

    @classmethod
    def standard(cls, **overrides) -> "ExecutionPolicy":
        return cls(profile="standard", **overrides)

    @classmethod
    def comprehensive(cls, **overrides) -> "ExecutionPolicy":
        return cls(profile="comprehensive", **overrides)


@dataclass(frozen=True)
class ExecutionRequest:
    """A typed command request.

    Supply exactly one of ``argv`` and ``shell_command``. Use ``from_shell`` to
    make full-shell intent conspicuous. ``workdir`` is confined to an executor's
    ``workspace_root`` when one is configured.
    """

    argv: Optional[Tuple[str, ...]] = None
    shell_command: Optional[str] = None
    workdir: Optional[Union[str, Path]] = None
    env: Mapping[str, str] = field(default_factory=dict)
    backend: str = "host"  # host | docker
    timeout_seconds: Optional[float] = None  # None inherits the policy
    stdin: Optional[Union[str, bytes]] = None
    tool_name: Optional[str] = None
    tool_version: Optional[str] = None
    execution_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    idempotency_key: Optional[str] = None
    metadata: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.argv is not None:
            if isinstance(self.argv, (str, bytes)):
                raise ExecutionValidationError("argv must be a sequence of arguments, not a command string")
            object.__setattr__(self, "argv", tuple(self.argv))
        if (self.argv is None) == (self.shell_command is None):
            raise ExecutionValidationError("supply exactly one of argv or shell_command")
        if self.argv is not None:
            if not self.argv:
                raise ExecutionValidationError("argv must not be empty")
            for arg in self.argv:
                if not isinstance(arg, str) or not arg or "\x00" in arg:
                    raise ExecutionValidationError("every argv item must be a non-empty string without NUL")
        else:
            if not isinstance(self.shell_command, str) or not self.shell_command.strip():
                raise ExecutionValidationError("shell_command must be a non-empty string")
            if "\x00" in self.shell_command:
                raise ExecutionValidationError("shell_command contains a NUL byte")
        if self.backend not in {"host", "docker"}:
            raise ExecutionValidationError("backend must be 'host' or 'docker'")
        if self.timeout_seconds is not None:
            _validate_timeout(self.timeout_seconds, "request timeout_seconds")
        if self.stdin is not None and not isinstance(self.stdin, (str, bytes)):
            raise ExecutionValidationError("stdin must be text, bytes, or None")
        copied_env = dict(self.env)
        for key, value in copied_env.items():
            _validate_env_entry(key, value)
        object.__setattr__(self, "env", copied_env)
        if (
            not isinstance(self.execution_id, str)
            or not _ID_RE.fullmatch(self.execution_id)
            or self.execution_id in {".", ".."}
        ):
            raise ExecutionValidationError("execution_id must be 1-128 safe filename characters")
        for name in ("tool_name", "tool_version", "idempotency_key"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or "\x00" in value):
                raise ExecutionValidationError(f"{name} must be text without NUL")
        copied_metadata = dict(self.metadata)
        if any(not isinstance(k, str) or not isinstance(v, str) for k, v in copied_metadata.items()):
            raise ExecutionValidationError("metadata keys and values must be strings")
        object.__setattr__(self, "metadata", copied_metadata)

    @classmethod
    def from_argv(cls, argv: Sequence[str], **kwargs) -> "ExecutionRequest":
        # Let the request reject a raw command string before tuple() could turn
        # it into a misleading sequence of one-character arguments.
        return cls(argv=argv, **kwargs)

    @classmethod
    def from_shell(cls, command: str, **kwargs) -> "ExecutionRequest":
        return cls(shell_command=command, **kwargs)


@dataclass(frozen=True)
class ExecutionIssue:
    """Structured terminal error suitable for model and UI consumption."""

    kind: str
    message: str
    retryable: bool = False


@dataclass(frozen=True)
class ExecutionResult:
    execution_id: str
    backend: str
    status: str  # completed | failed | timed_out | cancelled | error
    exit_code: Optional[int]
    argv: Tuple[str, ...]
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    stdout_bytes: int
    stderr_bytes: int
    stdout_path: str
    stderr_path: str
    stdout_artifact_truncated: bool
    stderr_artifact_truncated: bool
    stdout_sha256: str
    stderr_sha256: str
    artifact_dir: str
    metadata_path: str
    workdir: str
    started_at: float
    finished_at: float
    duration_seconds: float
    tool_name: str
    tool_version: str
    executable: Optional[str] = None
    idempotency_key: Optional[str] = None
    metadata: Mapping[str, str] = field(default_factory=dict)
    backend_metadata: Mapping[str, str] = field(default_factory=dict)
    error: Optional[ExecutionIssue] = None

    @property
    def success(self) -> bool:
        return self.status == "completed" and self.exit_code == 0

    @property
    def ok(self) -> bool:
        return self.success

    @property
    def timed_out(self) -> bool:
        return self.status == "timed_out"

    @property
    def cancelled(self) -> bool:
        return self.status == "cancelled"

    @property
    def returncode(self) -> Optional[int]:
        return self.exit_code

    def to_dict(self) -> dict:
        value = asdict(self)
        value["argv"] = list(self.argv)
        value["success"] = self.success
        value["timed_out"] = self.timed_out
        value["cancelled"] = self.cancelled
        return value


@dataclass(frozen=True)
class ExecutionEvent:
    """A synchronous stream event; terminal events carry the complete result."""

    sequence: int
    kind: str  # started | stdout | stderr | completed
    timestamp: float
    data: str = ""
    result: Optional[ExecutionResult] = None


class _StreamCapture:
    """Reader-thread state; only the reader mutates counters before joining."""

    def __init__(
        self,
        name: str,
        path: Path,
        pipe,
        events: queue.Queue,
        stop: threading.Event,
        memory_limit: int,
        artifact_limit: Optional[int],
    ) -> None:
        self.name = name
        self.path = path
        self.pipe = pipe
        self.events = events
        self.stop = stop
        self.memory_limit = memory_limit
        self.artifact_limit = artifact_limit
        self.memory = bytearray()
        self.total_bytes = 0
        self.artifact_bytes = 0
        self.hash = hashlib.sha256()
        self.error: Optional[OSError] = None
        self.thread = threading.Thread(target=self._read, name=f"rek-{name}-{uuid.uuid4().hex[:6]}", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _put(self, item) -> None:
        while not self.stop.is_set():
            try:
                self.events.put(item, timeout=0.1)
                return
            except queue.Full:
                continue

    def _read(self) -> None:
        try:
            with self.path.open("wb") as artifact:
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
                while True:
                    chunk = self.pipe.read(64 * 1024)
                    if not chunk:
                        break
                    self.total_bytes += len(chunk)
                    memory_room = max(0, self.memory_limit - len(self.memory))
                    if memory_room:
                        self.memory.extend(chunk[:memory_room])
                    artifact_room = (
                        len(chunk)
                        if self.artifact_limit is None
                        else max(0, self.artifact_limit - self.artifact_bytes)
                    )
                    if artifact_room:
                        captured = chunk[:artifact_room]
                        try:
                            artifact.write(captured)
                            artifact.flush()
                            self.hash.update(captured)
                            self.artifact_bytes += len(captured)
                        except OSError as exc:
                            # Continue draining so a failed artifact cannot deadlock
                            # the child. The terminal result reports the failure.
                            self.error = self.error or exc
                            self.artifact_limit = self.artifact_bytes
                    self._put((self.name, chunk))
        except OSError as exc:
            self.error = self.error or exc
        finally:
            try:
                self.pipe.close()
            except OSError:
                pass
            # EOF must be delivered even after early generator closure; the main
            # loop is draining at that point and the queue cannot stay full.
            while True:
                try:
                    self.events.put((self.name, None), timeout=0.1)
                    break
                except queue.Full:
                    if self.stop.is_set():
                        # The owner drains once more after setting stop.
                        try:
                            self.events.put_nowait((self.name, None))
                        except queue.Full:
                            pass
                        break

    @property
    def artifact_truncated(self) -> bool:
        return self.artifact_bytes < self.total_bytes

    def text(self) -> str:
        return bytes(self.memory).decode("utf-8", errors="replace")


@dataclass
class _Prepared:
    request: ExecutionRequest
    policy: ExecutionPolicy
    execution_dir: Path
    artifact_dir: Path
    workdir: Path
    argv: Tuple[str, ...]
    environment: Dict[str, str]
    metadata_path: Path
    backend_metadata: Dict[str, str]
    executable: Optional[str] = None
    mount_source: Optional[Path] = None
    container_workdir: Optional[str] = None


class BaseExecutor:
    """Common synchronous and streaming-ish API for execution backends."""

    backend = ""

    def run(
        self,
        request: ExecutionRequest,
        policy: Optional[ExecutionPolicy] = None,
        cancel_event: Optional[threading.Event] = None,
        on_event: Optional[Callable[[ExecutionEvent], None]] = None,
    ) -> ExecutionResult:
        terminal: Optional[ExecutionResult] = None
        for event in self.stream(request, policy, cancel_event):
            if on_event is not None:
                on_event(event)
            if event.result is not None:
                terminal = event.result
        if terminal is None:  # defensive: implementations always terminate
            raise ExecutionError("executor ended without a terminal result")
        return terminal

    def stream(
        self,
        request: ExecutionRequest,
        policy: Optional[ExecutionPolicy] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Iterator[ExecutionEvent]:
        raise NotImplementedError

    def _check_backend(self, request: ExecutionRequest) -> None:
        if request.backend != self.backend:
            raise ExecutionValidationError(
                f"request explicitly selects {self.backend!r} via backend={request.backend!r}; "
                f"use the matching executor (wanted {self.backend!r})"
            )

    def _prepare(
        self,
        request: ExecutionRequest,
        policy: Optional[ExecutionPolicy],
    ) -> _Prepared:
        self._check_backend(request)
        policy = policy or ExecutionPolicy()
        if request.shell_command is not None and not policy.allows_shell_command:
            raise ExecutionValidationError(
                "shell_command requires ExecutionPolicy(profile='comprehensive'); "
                "argv remains available in every profile"
            )
        artifact_root = self.artifact_root
        execution_dir = artifact_root / request.execution_id
        try:
            execution_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        except FileExistsError as exc:
            raise ExecutionValidationError(
                f"execution_id {request.execution_id!r} already has an artifact directory"
            ) from exc
        artifact_dir = execution_dir / "artifacts"
        artifact_dir.mkdir(mode=0o700)
        try:
            workdir = self._resolve_workdir(request, execution_dir)
        except Exception:
            # A rejected workdir must not consume an execution id or leave an
            # artifact record that looks like a real command attempt.
            shutil.rmtree(execution_dir, ignore_errors=True)
            raise
        if request.argv is not None:
            argv = tuple(request.argv)
        else:
            argv = (policy.shell_executable, "-c", request.shell_command or "")
        environment = self._environment(request, policy)
        return _Prepared(
            request=request,
            policy=policy,
            execution_dir=execution_dir,
            artifact_dir=artifact_dir,
            workdir=workdir,
            argv=argv,
            environment=environment,
            metadata_path=execution_dir / "result.json",
            backend_metadata={},
        )

    def _environment(self, request: ExecutionRequest, policy: ExecutionPolicy) -> Dict[str, str]:
        if policy.inherit_environment:
            environment = dict(os.environ)
        else:
            environment = {
                key: os.environ[key] for key in policy.env_allowlist if key in os.environ
            }
        environment.update(request.env)
        return environment

    def _resolve_workdir(self, request: ExecutionRequest, execution_dir: Path) -> Path:
        if self.workspace_root is None:
            if request.workdir is None:
                # No implicit repository cwd: each command receives a fresh,
                # empty scratch directory unless the operator selects one.
                workdir = execution_dir / "workdir"
                workdir.mkdir(mode=0o700)
                return workdir.resolve()
            workdir = Path(request.workdir).expanduser()
        else:
            root = self.workspace_root
            workdir = root if request.workdir is None else Path(request.workdir).expanduser()
            if not workdir.is_absolute():
                workdir = root / workdir
        try:
            resolved = workdir.resolve(strict=True)
        except OSError as exc:
            raise ExecutionValidationError(f"workdir does not exist: {workdir}") from exc
        if not resolved.is_dir():
            raise ExecutionValidationError(f"workdir is not a directory: {resolved}")
        if self.workspace_root is not None:
            try:
                resolved.relative_to(self.workspace_root)
            except ValueError as exc:
                raise ExecutionValidationError(
                    f"workdir {resolved} escapes workspace_root {self.workspace_root}"
                ) from exc
        return resolved

    def _popen_kwargs(self, prepared: _Prepared) -> dict:
        return {
            "cwd": str(prepared.workdir),
            "env": prepared.environment,
            "stdin": subprocess.PIPE if prepared.request.stdin is not None else subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "shell": False,
            "bufsize": 0,
            "start_new_session": os.name == "posix",
        }

    def _spawn(self, prepared: _Prepared) -> subprocess.Popen:
        raise NotImplementedError

    def _terminate(self, process: subprocess.Popen, prepared: _Prepared, force: bool) -> None:
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL if force else signal.SIGTERM)
            elif force:
                process.kill()
            else:
                process.terminate()
        except ProcessLookupError:
            pass
        except OSError:
            try:
                process.kill() if force else process.terminate()
            except OSError:
                pass

    def _cleanup_abandoned(self, prepared: _Prepared) -> None:
        """Backend hook for resources such as containers after generator close."""

    def stream(
        self,
        request: ExecutionRequest,
        policy: Optional[ExecutionPolicy] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Iterator[ExecutionEvent]:
        prepared = self._prepare(request, policy)
        policy = prepared.policy
        cancel_event = cancel_event or threading.Event()
        sequence = 0
        started_at = time.time()
        started_monotonic = time.monotonic()
        timeout = (
            prepared.request.timeout_seconds
            if prepared.request.timeout_seconds is not None
            else policy.timeout_seconds
        )
        deadline = None if timeout is None else started_monotonic + timeout
        stdout_path = prepared.artifact_dir / "stdout.bin"
        stderr_path = prepared.artifact_dir / "stderr.bin"
        process: Optional[subprocess.Popen] = None
        captures = []
        events: queue.Queue = queue.Queue(maxsize=128)
        stop_readers = threading.Event()
        terminal_status = "error"
        issue: Optional[ExecutionIssue] = None
        terminal_emitted = False
        termination_reason: Optional[str] = None
        termination_at: Optional[float] = None
        forced = False
        input_error: Optional[str] = None

        def next_sequence() -> int:
            nonlocal sequence
            sequence += 1
            return sequence

        def make_result(status: str, exit_code: Optional[int], error: Optional[ExecutionIssue]) -> ExecutionResult:
            nonlocal issue
            finished = time.time()
            if any(c.error for c in captures):
                messages = [f"{c.name}: {c.error}" for c in captures if c.error]
                artifact_issue = ExecutionIssue("artifact_error", "; ".join(messages), retryable=True)
                if error is None:
                    status, error = "error", artifact_issue
                    issue = error
            if input_error and error is None:
                status = "error"
                error = ExecutionIssue("stdin_error", input_error)
            stdout_capture = next((c for c in captures if c.name == "stdout"), None)
            stderr_capture = next((c for c in captures if c.name == "stderr"), None)
            tool_name = prepared.request.tool_name or Path(prepared.argv[0]).name
            result = ExecutionResult(
                execution_id=prepared.request.execution_id,
                backend=self.backend,
                status=status,
                exit_code=exit_code,
                argv=prepared.argv,
                stdout=stdout_capture.text() if stdout_capture else "",
                stderr=stderr_capture.text() if stderr_capture else "",
                stdout_truncated=bool(stdout_capture and stdout_capture.total_bytes > len(stdout_capture.memory)),
                stderr_truncated=bool(stderr_capture and stderr_capture.total_bytes > len(stderr_capture.memory)),
                stdout_bytes=stdout_capture.total_bytes if stdout_capture else 0,
                stderr_bytes=stderr_capture.total_bytes if stderr_capture else 0,
                stdout_path=str(stdout_path),
                stderr_path=str(stderr_path),
                stdout_artifact_truncated=bool(stdout_capture and stdout_capture.artifact_truncated),
                stderr_artifact_truncated=bool(stderr_capture and stderr_capture.artifact_truncated),
                stdout_sha256=stdout_capture.hash.hexdigest() if stdout_capture else hashlib.sha256(b"").hexdigest(),
                stderr_sha256=stderr_capture.hash.hexdigest() if stderr_capture else hashlib.sha256(b"").hexdigest(),
                artifact_dir=str(prepared.artifact_dir),
                metadata_path=str(prepared.metadata_path),
                workdir=str(prepared.workdir),
                started_at=started_at,
                finished_at=finished,
                duration_seconds=max(0.0, time.monotonic() - started_monotonic),
                tool_name=tool_name,
                tool_version=prepared.request.tool_version or "unknown",
                executable=prepared.executable,
                idempotency_key=prepared.request.idempotency_key,
                metadata=dict(prepared.request.metadata),
                backend_metadata=dict(prepared.backend_metadata),
                error=error,
            )
            try:
                prepared.metadata_path.write_text(
                    json.dumps(result.to_dict(), indent=2, sort_keys=True), encoding="utf-8"
                )
                os.chmod(prepared.metadata_path, 0o600)
            except OSError as exc:
                result = replace(
                    result,
                    status="error",
                    error=ExecutionIssue("artifact_error", f"cannot write result metadata: {exc}", True),
                )
            return result

        try:
            try:
                stdout_path.touch(mode=0o600, exist_ok=False)
                stderr_path.touch(mode=0o600, exist_ok=False)
            except OSError as exc:
                result = make_result(
                    "error", None,
                    ExecutionIssue("artifact_error", f"cannot initialize output artifacts: {exc}", True),
                )
                terminal_emitted = True
                yield ExecutionEvent(next_sequence(), "completed", time.time(), result=result)
                return
            if cancel_event.is_set():
                terminal_status = "cancelled"
                issue = ExecutionIssue("cancelled", "cancellation was requested before process start")
                result = make_result(terminal_status, None, issue)
                terminal_emitted = True
                yield ExecutionEvent(next_sequence(), "completed", time.time(), result=result)
                return
            try:
                process = self._spawn(prepared)
            except (OSError, subprocess.SubprocessError) as exc:
                terminal_status = "error"
                issue = ExecutionIssue("spawn_error", str(exc), retryable=isinstance(exc, PermissionError))
                result = make_result(terminal_status, None, issue)
                terminal_emitted = True
                yield ExecutionEvent(next_sequence(), "completed", time.time(), result=result)
                return

            prepared.backend_metadata.setdefault("pid", str(process.pid))
            yield ExecutionEvent(
                next_sequence(), "started", time.time(),
                data=json.dumps({"argv": list(prepared.argv), "backend": self.backend}),
            )
            captures = [
                _StreamCapture(
                    "stdout", stdout_path, process.stdout, events, stop_readers,
                    policy.max_stdout_bytes, policy.max_artifact_bytes,
                ),
                _StreamCapture(
                    "stderr", stderr_path, process.stderr, events, stop_readers,
                    policy.max_stderr_bytes, policy.max_artifact_bytes,
                ),
            ]
            for capture in captures:
                capture.start()

            if prepared.request.stdin is not None:
                payload = prepared.request.stdin
                payload = payload.encode("utf-8") if isinstance(payload, str) else payload

                def write_stdin() -> None:
                    nonlocal input_error
                    try:
                        process.stdin.write(payload)
                        process.stdin.close()
                    except (BrokenPipeError, OSError):
                        # Early process exit commonly closes stdin; this is not a
                        # second failure when the process result already explains it.
                        try:
                            process.stdin.close()
                        except OSError:
                            pass

                threading.Thread(target=write_stdin, name="rek-stdin", daemon=True).start()

            open_streams = 2
            while True:
                try:
                    name, chunk = events.get(timeout=0.05)
                    if chunk is None:
                        open_streams -= 1
                    else:
                        yield ExecutionEvent(
                            next_sequence(), name, time.time(),
                            data=chunk.decode("utf-8", errors="replace"),
                        )
                except queue.Empty:
                    pass

                now = time.monotonic()
                if termination_reason is None and cancel_event.is_set():
                    termination_reason = "cancelled"
                    termination_at = now
                    self._terminate(process, prepared, force=False)
                elif termination_reason is None and deadline is not None and now >= deadline:
                    termination_reason = "timed_out"
                    termination_at = now
                    self._terminate(process, prepared, force=False)
                elif (
                    termination_reason is not None and not forced
                    and now - (termination_at or now) >= policy.termination_grace_seconds
                    and process.poll() is None
                ):
                    forced = True
                    self._terminate(process, prepared, force=True)

                if process.poll() is not None and open_streams == 0 and events.empty():
                    break

            process.wait()
            stop_readers.set()
            for capture in captures:
                capture.thread.join(timeout=1.0)
            exit_code = process.returncode
            if termination_reason == "timed_out":
                terminal_status = "timed_out"
                issue = ExecutionIssue("timeout", f"execution exceeded {timeout:g} seconds", retryable=True)
            elif termination_reason == "cancelled":
                terminal_status = "cancelled"
                issue = ExecutionIssue("cancelled", "execution was cancelled", retryable=True)
            elif exit_code == 0:
                terminal_status = "completed"
            else:
                terminal_status = "failed"
                issue = ExecutionIssue("nonzero_exit", f"process exited with status {exit_code}")
            result = make_result(terminal_status, exit_code, issue)
            terminal_emitted = True
            yield ExecutionEvent(next_sequence(), "completed", time.time(), result=result)
        except GeneratorExit:
            # Closing a live stream must not leave a shell, fuzzer, or container
            # running in the background.
            terminal_status = "cancelled"
            issue = ExecutionIssue("cancelled", "output stream closed")
            if process is not None and process.poll() is None:
                termination_reason = termination_reason or "cancelled"
                self._terminate(process, prepared, force=True)
                try:
                    process.wait(timeout=max(1.0, policy.termination_grace_seconds))
                except (subprocess.TimeoutExpired, OSError):
                    self._cleanup_abandoned(prepared)
            stop_readers.set()
            for capture in captures:
                capture.thread.join(timeout=1.0)
            make_result(
                terminal_status,
                process.returncode if process is not None else None,
                issue,
            )
            terminal_emitted = True
            raise
        except Exception as exc:
            # Unexpected adapter/reader failures become structured results rather
            # than leaking a running subprocess or an opaque generator exception.
            if process is not None and process.poll() is None:
                self._terminate(process, prepared, force=True)
                try:
                    process.wait(timeout=max(1.0, policy.termination_grace_seconds))
                except (subprocess.TimeoutExpired, OSError):
                    self._cleanup_abandoned(prepared)
            stop_readers.set()
            for capture in captures:
                capture.thread.join(timeout=1.0)
            result = make_result("error", process.returncode if process else None, ExecutionIssue("executor_error", str(exc)))
            terminal_emitted = True
            yield ExecutionEvent(next_sequence(), "completed", time.time(), result=result)
        finally:
            stop_readers.set()
            if process is not None and process.poll() is None:
                self._terminate(process, prepared, force=True)
                self._cleanup_abandoned(prepared)
            if not terminal_emitted and not captures:
                # Validation happens before this generator body. This branch is
                # reserved for very early adapter failures.
                make_result(terminal_status, None, issue or ExecutionIssue("executor_error", "execution did not start"))


class HostExecutor(BaseExecutor):
    """Execute real host binaries without an implicit shell."""

    backend = "host"

    def __init__(
        self,
        workspace_root: Optional[Union[str, Path]] = None,
        artifact_root: Optional[Union[str, Path]] = None,
    ) -> None:
        self.workspace_root = (
            Path(workspace_root).expanduser().resolve(strict=True) if workspace_root is not None else None
        )
        if self.workspace_root is not None and not self.workspace_root.is_dir():
            raise ExecutionValidationError("workspace_root must be an existing directory")
        if artifact_root is None:
            # A private per-executor root avoids shared predictable artifact
            # directories while preserving evidence after each command exits.
            artifact_root = Path(tempfile.mkdtemp(prefix="rek-execution-artifacts-"))
        self.artifact_root = Path(artifact_root).expanduser().resolve()
        self.artifact_root.mkdir(mode=0o700, parents=True, exist_ok=True)

    def _prepare(self, request: ExecutionRequest, policy: Optional[ExecutionPolicy]) -> _Prepared:
        prepared = super()._prepare(request, policy)
        executable = prepared.argv[0]
        if os.path.sep in executable or (os.path.altsep and os.path.altsep in executable):
            candidate = Path(executable)
            if not candidate.is_absolute():
                candidate = prepared.workdir / candidate
            prepared.executable = str(candidate.resolve())
        else:
            prepared.executable = shutil.which(executable, path=prepared.environment.get("PATH"))
        return prepared

    def _spawn(self, prepared: _Prepared) -> subprocess.Popen:
        return subprocess.Popen(prepared.argv, **self._popen_kwargs(prepared))


class DockerExecutor(BaseExecutor):
    """Run a command in a disposable, explicitly selected Docker container."""

    backend = "docker"

    def __init__(
        self,
        image: str,
        workspace_root: Optional[Union[str, Path]] = None,
        artifact_root: Optional[Union[str, Path]] = None,
        docker_binary: str = "docker",
        user: Optional[str] = None,
    ) -> None:
        if not image or "\x00" in image:
            raise ExecutionValidationError("a Docker image is required")
        if user is not None and (not isinstance(user, str) or not user or "\x00" in user):
            raise ExecutionValidationError("Docker user must be non-empty text without NUL")
        self.image = image
        self.docker_binary = docker_binary
        self.user = user
        self.workspace_root = (
            Path(workspace_root).expanduser().resolve(strict=True) if workspace_root is not None else None
        )
        if self.workspace_root is not None and not self.workspace_root.is_dir():
            raise ExecutionValidationError("workspace_root must be an existing directory")
        if artifact_root is None:
            # A private per-executor root avoids shared predictable artifact
            # directories while preserving evidence after each command exits.
            artifact_root = Path(tempfile.mkdtemp(prefix="rek-execution-artifacts-"))
        self.artifact_root = Path(artifact_root).expanduser().resolve()
        self.artifact_root.mkdir(mode=0o700, parents=True, exist_ok=True)

    def _environment(self, request: ExecutionRequest, policy: ExecutionPolicy) -> Dict[str, str]:
        # The CLI needs normal process variables plus Docker connection settings.
        # The container gets only these safe defaults and explicit request.env;
        # host PATH/HOME and inherited credentials are not mounted into it.
        cli_environment = {
            key: os.environ[key] for key in policy.env_allowlist if key in os.environ
        }
        for key in ("DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "DOCKER_CONTEXT"):
            if key in os.environ:
                cli_environment[key] = os.environ[key]
        cli_environment.update({"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TMPDIR": "/tmp"})
        cli_environment.update(request.env)
        return cli_environment

    def _prepare(self, request: ExecutionRequest, policy: Optional[ExecutionPolicy]) -> _Prepared:
        prepared = super()._prepare(request, policy)
        if self.workspace_root is not None:
            mount_source = self.workspace_root
            relative = prepared.workdir.relative_to(self.workspace_root)
            container_workdir = "/workspace" + (
                "/" + relative.as_posix() if relative != Path(".") else ""
            )
        else:
            # An explicitly selected workdir (or a fresh scratch workdir) is the
            # only host path exposed to this container.
            mount_source = prepared.workdir
            container_workdir = "/workspace"
        prepared.mount_source = mount_source
        prepared.container_workdir = container_workdir
        prepared.executable = shutil.which(self.docker_binary, path=prepared.environment.get("PATH"))
        prepared.backend_metadata.update({
            "image": self.image,
            "container": self._container_name(prepared),
            "container_workdir": container_workdir,
            "network": prepared.policy.docker_network,
        })
        return prepared

    @staticmethod
    def _container_name(prepared: _Prepared) -> str:
        return "rek-" + prepared.request.execution_id.lower().replace("_", "-").replace(".", "-")

    def _docker_argv(self, prepared: _Prepared) -> Tuple[str, ...]:
        policy = prepared.policy
        args = [
            self.docker_binary, "run", "--rm", "--pull=never",
            "--name", self._container_name(prepared),
            "--network", policy.docker_network,
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--mount", f"type=bind,source={prepared.mount_source},target=/workspace",
            "--workdir", prepared.container_workdir or "/workspace",
        ]
        if prepared.request.stdin is not None:
            args.append("--interactive")
        if policy.docker_memory is not None:
            args.extend(["--memory", policy.docker_memory])
        if policy.docker_cpus is not None:
            args.extend(["--cpus", str(policy.docker_cpus)])
        if policy.docker_pids_limit is not None:
            args.extend(["--pids-limit", str(policy.docker_pids_limit)])
        if self.user is not None:
            args.extend(["--user", self.user])
        # Values come from the CLI environment, not command-line arguments.
        for key in sorted(prepared.request.env):
            args.extend(["--env", key])
        for key in ("LANG", "LC_ALL", "TMPDIR"):
            if key not in prepared.request.env and key in prepared.environment:
                args.extend(["--env", key])
        args.append(self.image)
        args.extend(prepared.argv)
        return tuple(args)

    def _spawn(self, prepared: _Prepared) -> subprocess.Popen:
        return subprocess.Popen(self._docker_argv(prepared), **self._popen_kwargs(prepared))

    def _terminate(self, process: subprocess.Popen, prepared: _Prepared, force: bool) -> None:
        # Killing only the Docker CLI can leave the container alive. `rm -f`
        # terminates the actual workload and is idempotent after normal --rm.
        self._remove_container(prepared)
        super()._terminate(process, prepared, force=True)

    def _remove_container(self, prepared: _Prepared) -> None:
        name = self._container_name(prepared)
        try:
            subprocess.run(
                [self.docker_binary, "rm", "--force", name],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=prepared.environment,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass

    def _cleanup_abandoned(self, prepared: _Prepared) -> None:
        self._remove_container(prepared)


class ExecutionEngine:
    """Small backend router with no implicit Docker configuration or fallback."""

    def __init__(
        self,
        host: Optional[HostExecutor] = None,
        docker: Optional[DockerExecutor] = None,
    ) -> None:
        self.executors: Dict[str, BaseExecutor] = {}
        if host is not None:
            self.executors["host"] = host
        if docker is not None:
            self.executors["docker"] = docker

    def executor(self, backend: str) -> BaseExecutor:
        try:
            return self.executors[backend]
        except KeyError as exc:
            raise BackendUnavailableError(
                f"execution backend {backend!r} was requested but is not configured"
            ) from exc

    def run(self, request: ExecutionRequest, **kwargs) -> ExecutionResult:
        return self.executor(request.backend).run(request, **kwargs)

    def stream(self, request: ExecutionRequest, **kwargs) -> Iterator[ExecutionEvent]:
        return self.executor(request.backend).stream(request, **kwargs)


def _validate_timeout(value, name: str) -> None:
    if value is None:
        return
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ExecutionValidationError(f"{name} must be finite and positive or None")


def _validate_nonnegative_int(value, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ExecutionValidationError(f"{name} must be a non-negative integer")


def _validate_env_entry(key, value) -> None:
    if not isinstance(key, str) or not _ENV_RE.fullmatch(key):
        raise ExecutionValidationError(f"invalid environment variable name: {key!r}")
    if not isinstance(value, str) or "\x00" in value:
        raise ExecutionValidationError(f"environment variable {key} must be text without NUL")


__all__ = [
    "DEFAULT_ENV_ALLOWLIST",
    "BackendUnavailableError",
    "BaseExecutor",
    "DockerExecutor",
    "ExecutionEngine",
    "ExecutionError",
    "ExecutionEvent",
    "ExecutionIssue",
    "ExecutionPolicy",
    "ExecutionRequest",
    "ExecutionResult",
    "ExecutionValidationError",
    "HostExecutor",
]
