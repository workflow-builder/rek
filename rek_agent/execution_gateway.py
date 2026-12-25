"""Research-script execution with an explicit offline Docker boundary.

Model-authored JavaScript runs only in a disposable network-isolated container.
There is no implicit host fallback, shell expansion, secret inheritance, or
implicit image pull. Scoped recon adapters remain separate fixed-argv tools.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

from .execution import DockerExecutor, ExecutionEngine, ExecutionPolicy, ExecutionRequest

SCRIPT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\.js$")


class ResearchExecutionGateway:
    def __init__(self, workspace: str | Path, artifact_root: str | Path, image: str = "node:22-bookworm-slim"):
        self.workspace = Path(workspace).resolve()
        self.workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.artifact_root = Path(artifact_root).resolve()
        self.image = os.environ.get("REK_OFFLINE_IMAGE", image)
        self.engine = None

    def _engine(self) -> ExecutionEngine:
        if self.engine is None:
            if not shutil.which("docker"):
                raise RuntimeError("Docker is required for offline research scripts")
            self.engine = ExecutionEngine(docker=DockerExecutor(
                image=self.image, workspace_root=self.workspace,
                artifact_root=self.artifact_root, user="node",
            ))
        return self.engine

    def write_script(self, name: str, source: str) -> dict:
        if not SCRIPT_NAME.fullmatch(name or "") or name.startswith("."):
            raise ValueError("script name must be a simple .js filename")
        if not isinstance(source, str) or not source.strip():
            raise ValueError("script source is required")
        if len(source.encode("utf-8")) > 32_000:
            raise ValueError("script source exceeds 32 KiB")
        path = self.workspace / name
        if path.is_symlink() or path.exists():
            raise ValueError("script already exists; choose a new versioned filename")
        path.write_text(source, encoding="utf-8")
        os.chmod(path, 0o600)
        return {"script": name, "bytes": path.stat().st_size, "backend": "docker", "network": "none"}

    def run_script(self, name: str, timeout: int = 30) -> dict:
        if not SCRIPT_NAME.fullmatch(name or ""):
            raise ValueError("invalid script filename")
        path = self.workspace / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("script does not exist in the run workspace")
        if path.stat().st_size > 32_000:
            raise ValueError("script exceeds 32 KiB")
        request = ExecutionRequest.from_argv(
            ["node", name], backend="docker", timeout_seconds=min(max(1, int(timeout)), 60),
            tool_name="offline-research-script", metadata={"script": name, "network": "none"},
        )
        policy = ExecutionPolicy.standard(
            timeout_seconds=min(max(1, int(timeout)), 60),
            max_stdout_bytes=64_000, max_stderr_bytes=32_000,
            max_artifact_bytes=2 * 1024 * 1024,
            docker_network="none", docker_memory="256m", docker_cpus=0.5,
            docker_pids_limit=64,
        )
        result = self._engine().run(request, policy=policy)
        return {
            "execution_id": result.execution_id, "status": result.status,
            "exit_code": result.exit_code, "stdout": result.stdout,
            "stderr": result.stderr, "backend": "docker", "network": "none",
            "image": self.image, "stdout_artifact": result.stdout_path,
            "stderr_artifact": result.stderr_path,
            "duration_seconds": result.duration_seconds,
            "error": result.error.message if result.error else "",
        }

    def status(self) -> dict:
        return {
            "backend": "docker", "image": self.image, "network": "none",
            "docker_available": bool(shutil.which("docker")),
            "script_policy": "JavaScript only; 32 KiB; 60s; no host fallback; no implicit image pull",
        }
