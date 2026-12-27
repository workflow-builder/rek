"""Minimal Model Context Protocol (MCP) client for operator-configured servers.

MCP is how REK reaches external security sidecars it does not reimplement
in-process: reverse-engineering engines (Ghidra, rea), SAST/SCA services and
scanning platforms (ScopeSentry) all expose MCP tools. This client speaks
JSON-RPC 2.0 over stdio (newline-delimited), performs the initialize handshake,
lists a server's tools and calls them.

Safety posture: MCP is opt-in. Servers are only launched from an operator config
file (``$REK_MCP_CONFIG`` or ``$REK_HOME/mcp.json``); nothing is started
automatically. Commands are executed with ``shell=False`` and a fixed argv. Call
arguments are scope-checked by the tool layer before they leave REK.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
from pathlib import Path

from .config import CONFIG_DIR

PROTOCOL_VERSION = "2025-06-18"
MAX_SERVERS = 12


def config_path() -> Path:
    override = os.environ.get("REK_MCP_CONFIG")
    return Path(override) if override else Path(CONFIG_DIR) / "mcp.json"


class MCPError(RuntimeError):
    pass


class MCPServer:
    """One stdio MCP server subprocess with a background line reader."""

    def __init__(self, name: str, command: list[str], cwd: str | None = None, env: dict | None = None):
        if not command or not all(isinstance(part, str) and part for part in command):
            raise MCPError(f"server {name!r}: command must be a non-empty list of strings")
        self.name = name
        self.command = command
        self.cwd = cwd or None
        self.env = {str(k): str(v) for k, v in (env or {}).items()}
        self._proc: subprocess.Popen | None = None
        self._inbox: queue.Queue = queue.Queue()
        self._pending: dict[int, dict] = {}
        self._next_id = 0
        self._lock = threading.Lock()
        self.tools: list[dict] = []
        self.error = ""
        self.connected = False

    # --- transport --------------------------------------------------------
    def _reader(self, stream) -> None:
        for line in stream:
            line = line.strip()
            if not line:
                continue
            try:
                self._inbox.put(json.loads(line))
            except (ValueError, TypeError):
                continue

    def _send(self, message: dict) -> None:
        assert self._proc and self._proc.stdin
        self._proc.stdin.write(json.dumps(message) + "\n")
        self._proc.stdin.flush()

    def _rpc(self, method: str, params: dict | None, timeout: float = 30.0) -> dict:
        with self._lock:
            self._next_id += 1
            request_id = self._next_id
        self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})
        import time as _time
        deadline = _time.monotonic() + timeout
        while True:
            if request_id in self._pending:
                return self._pending.pop(request_id)
            remaining = deadline - _time.monotonic()
            if remaining <= 0:
                raise MCPError(f"timeout waiting for {method}")
            try:
                message = self._inbox.get(timeout=remaining)
            except queue.Empty:
                raise MCPError(f"timeout waiting for {method}")
            mid = message.get("id")
            if mid is None:
                continue  # a notification; ignore
            if mid == request_id:
                if "error" in message:
                    raise MCPError(str(message["error"]))
                return message.get("result", {})
            self._pending[mid] = message.get("result", {})

    # --- lifecycle --------------------------------------------------------
    def connect(self, timeout: float = 30.0) -> None:
        env = os.environ.copy()
        env.update(self.env)
        try:
            self._proc = subprocess.Popen(
                self.command, cwd=self.cwd, env=env, shell=False,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, bufsize=1,
            )
        except (OSError, ValueError) as exc:
            self.error = str(exc)
            raise MCPError(self.error) from exc
        threading.Thread(target=self._reader, args=(self._proc.stdout,), daemon=True).start()
        try:
            self._rpc("initialize", {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "rek", "version": "1"},
            }, timeout=timeout)
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            result = self._rpc("tools/list", {}, timeout=timeout)
            self.tools = result.get("tools", []) if isinstance(result, dict) else []
            self.connected = True
        except MCPError as exc:
            self.error = str(exc)
            self.stop()
            raise

    def call(self, tool: str, arguments: dict, timeout: float = 60.0) -> dict:
        if not self.connected:
            raise MCPError(f"server {self.name!r} is not connected")
        result = self._rpc("tools/call", {"name": tool, "arguments": arguments or {}}, timeout=timeout)
        return result if isinstance(result, dict) else {"content": result}

    def stop(self) -> None:
        self.connected = False
        proc = self._proc
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except (OSError, subprocess.SubprocessError):
            try:
                proc.kill()
            except OSError:
                pass
        self._proc = None


class MCPManager:
    """Loads operator MCP server configs and connects lazily on first use."""

    def __init__(self, servers: dict[str, dict] | None = None):
        self._configs = servers or {}
        self._servers: dict[str, MCPServer] = {}
        self.load_error = ""

    @classmethod
    def load(cls, path: Path | None = None) -> "MCPManager":
        path = path or config_path()
        manager = cls()
        if not path.is_file() or path.is_symlink():
            return manager  # MCP stays disabled unless the operator configures it
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            manager.load_error = f"cannot read {path}: {exc}"
            return manager
        servers = data.get("servers", {}) if isinstance(data, dict) else {}
        manager._configs = {
            name: spec for name, spec in list(servers.items())[:MAX_SERVERS]
            if isinstance(spec, dict) and spec.get("command")
        }
        return manager

    @property
    def enabled(self) -> bool:
        return bool(self._configs)

    def _server(self, name: str) -> MCPServer:
        if name not in self._configs:
            raise MCPError(f"unknown MCP server: {name}")
        server = self._servers.get(name)
        if server is None:
            spec = self._configs[name]
            server = MCPServer(name, spec.get("command", []), spec.get("cwd"), spec.get("env"))
            self._servers[name] = server
        if not server.connected and not server.error:
            server.connect()
        return server

    def list_tools(self) -> dict:
        out = {}
        for name in self._configs:
            try:
                server = self._server(name)
                out[name] = [
                    {"name": t.get("name"), "description": (t.get("description") or "")[:200]}
                    for t in server.tools
                ]
            except MCPError as exc:
                out[name] = {"error": str(exc)}
        return out

    def call(self, server: str, tool: str, arguments: dict, timeout: float = 60.0) -> dict:
        return self._server(server).call(tool, arguments, timeout=timeout)

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "config": str(config_path()),
            "load_error": self.load_error,
            "servers": {
                name: {
                    "command": spec.get("command", [])[:1],
                    "connected": name in self._servers and self._servers[name].connected,
                    "tools": len(self._servers[name].tools) if name in self._servers else 0,
                    "error": self._servers[name].error if name in self._servers else "",
                }
                for name, spec in self._configs.items()
            },
        }

    def stop(self) -> None:
        for server in self._servers.values():
            server.stop()
        self._servers.clear()
