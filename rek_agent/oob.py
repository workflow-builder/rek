"""Built-in out-of-band (OOB) callback listener for SSRF/XXE/RCE confirmation.

A single loopback HTTP server mints unique, unguessable tokens. A worker embeds
the token URL in a target request; if the server is contacted out of band, the
hit (method, path, source, headers) is recorded as correlated evidence. The
listener binds 127.0.0.1 only and performs no outbound network action, so it is
safe to run unattended. It replaces the "operator-approved callback" dependency
that the ssrf-review and XXE methodologies previously left unmet.

Scope note: a loopback callback proves a server-initiated request only when the
target can reach this host's loopback (the bundled lab, same-host services). For
a remote target an operator still supplies an externally reachable collaborator;
this listener never exposes itself beyond 127.0.0.1.
"""
from __future__ import annotations

import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Handler(BaseHTTPRequestHandler):
    server_version = "rek-oob/1"

    def log_message(self, *args) -> None:  # silence default stderr logging
        return

    def _record(self) -> None:
        listener = self.server.listener  # type: ignore[attr-defined]
        token = self.path.split("?", 1)[0].strip("/").split("/", 1)[0]
        hit = {
            "token": token,
            "method": self.command,
            "path": self.path,
            "source": self.client_address[0],
            "time": time.time(),
            "headers": {k.lower(): v for k, v in self.headers.items()},
        }
        recorded = listener._record_hit(token, hit)
        body = b"rek-oob\n"
        self.send_response(200 if recorded else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _record
    do_POST = _record
    do_PUT = _record
    do_HEAD = _record
    do_OPTIONS = _record


class OOBListener:
    """Loopback-only callback server. Lazily started on first registration."""

    def __init__(self, host: str = "127.0.0.1", max_tokens: int = 512, max_hits: int = 64):
        self.host = host
        self.max_tokens = max_tokens
        self.max_hits = max_hits
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._hits: dict[str, list[dict]] = {}

    # --- lifecycle --------------------------------------------------------
    def _ensure(self) -> None:
        if self._server is not None:
            return
        with self._lock:
            if self._server is not None:
                return
            server = ThreadingHTTPServer((self.host, 0), _Handler)
            server.listener = self  # type: ignore[attr-defined]
            thread = threading.Thread(target=server.serve_forever, name="rek-oob", daemon=True)
            thread.start()
            self._server, self._thread = server, thread

    @property
    def port(self) -> int:
        self._ensure()
        return self._server.server_address[1]  # type: ignore[union-attr]

    def stop(self) -> None:
        server = self._server
        if server is not None:
            try:
                server.shutdown()
                server.server_close()
            except OSError:
                pass
        self._server = None

    # --- token API --------------------------------------------------------
    def register(self) -> dict:
        self._ensure()
        token = "rek" + secrets.token_hex(10)
        with self._lock:
            if len(self._hits) >= self.max_tokens:
                # Drop the oldest token to stay bounded.
                self._hits.pop(next(iter(self._hits)), None)
            self._hits.setdefault(token, [])
        return {
            "token": token,
            "url": f"http://{self.host}:{self.port}/{token}",
            "marker": token,
            "note": "Embed this loopback URL/marker in one target request, then poll the token.",
        }

    def _record_hit(self, token: str, hit: dict) -> bool:
        with self._lock:
            if token not in self._hits:
                return False
            bucket = self._hits[token]
            if len(bucket) < self.max_hits:
                bucket.append(hit)
            return True

    def hits(self, token: str) -> list[dict]:
        with self._lock:
            return list(self._hits.get(token, []))

    def status(self) -> dict:
        running = self._server is not None
        return {
            "running": running,
            "host": self.host,
            "port": self.port if running else 0,
            "tokens": len(self._hits),
        }
