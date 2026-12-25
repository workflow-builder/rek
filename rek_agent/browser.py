"""Dedicated Playwright browser sessions with evidence capture and takeover."""
from __future__ import annotations

import json
import queue
import threading
import time
import uuid
from typing import Callable, Optional

from .artifacts import ArtifactStore, EvidenceRecorder
from .graph import KnowledgeGraph
from .safety import ScopeGate, ScopeViolation


class BrowserError(RuntimeError):
    pass


class BrowserSession:
    """All Playwright calls stay on one dedicated worker thread."""

    def __init__(
        self, graph: KnowledgeGraph, scope: ScopeGate, store: ArtifactStore,
        headless: bool = True, channel: str = "chrome",
        on_event: Optional[Callable[[str, dict], None]] = None,
    ):
        if not scope.enforcing:
            raise ValueError("browser research requires a positive scope")
        self.id = "browser-" + uuid.uuid4().hex[:12]
        self.graph = graph
        self.scope = scope
        self.recorder = EvidenceRecorder(graph, store)
        self.store = store
        self.headless = headless
        self.channel = channel
        self.on_event = on_event or (lambda kind, data: None)
        self.status = "created"
        self.current_url = "about:blank"
        self.error = ""
        self.operator_hold = False
        self._commands = queue.Queue()
        self._ready = threading.Event()
        self._hold_changed = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True, name=self.id)
        self.page = None
        self.context = None

    def emit(self, kind: str, data: dict) -> None:
        self.on_event(kind, {"browser_id": self.id, **data})
        self.graph.log_event(kind, {"browser_id": self.id, **data})

    def start(self, timeout: float = 30) -> None:
        if self.status != "created":
            raise BrowserError("browser session already started")
        self.status = "starting"
        self._thread.start()
        if not self._ready.wait(timeout):
            raise BrowserError(self.error or "browser did not start")
        if self.error:
            raise BrowserError(self.error)

    def _route(self, route):
        url = route.request.url
        if not url.startswith(("http://", "https://")):
            return route.continue_()
        bad = self.scope.check_targets([url])
        if bad:
            self.emit("browser_scope_block", {"url": url})
            return route.abort()
        return route.continue_()

    def _response(self, response):
        try:
            url = response.url
            if self.scope.check_targets([url]):
                return
            content_type = response.headers.get("content-type", "")
            if not any(part in content_type for part in (
                "html", "javascript", "json", "xml", "text", "css", "graphql", "x-www-form-urlencoded",
            )):
                return
            length = int(response.headers.get("content-length", "0") or 0)
            if length > 2 * 1024 * 1024:
                body = b""
            else:
                body = response.body()
            request = response.request
            request_body = (request.post_data or "").encode("utf-8")
            self.recorder.record_http(
                method=request.method, url=url, request_headers=request.headers,
                request_body=request_body, status=response.status, final_url=url,
                response_headers=response.headers, response_body=body,
                elapsed_ms=0, agent_id=self.id, task_id="browser",
            )
        except Exception as exc:
            self.graph.log_event("browser_capture_error", {"error": str(exc), "browser_id": self.id})

    def _run(self):
        browser = None
        try:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as playwright:
                options = {"headless": self.headless}
                if self.channel:
                    options["channel"] = self.channel
                browser = playwright.chromium.launch(**options)
                self.context = browser.new_context(
                    viewport={"width": 1440, "height": 1000},
                    ignore_https_errors=False,
                )
                self.page = self.context.new_page()
                self.page.route("**/*", self._route)
                self.page.on("response", self._response)
                self.status = "running"
                self._ready.set()
                self.emit("browser_ready", {"headless": self.headless})
                while self.status not in {"stopping", "failed"}:
                    try:
                        command, result = self._commands.get(timeout=0.25)
                    except queue.Empty:
                        continue
                    try:
                        result.put((True, self._execute(command)))
                    except Exception as exc:
                        result.put((False, exc))
                    finally:
                        self._commands.task_done()
        except Exception as exc:
            self.error = str(exc)
            self.status = "failed"
            self._ready.set()
            self.emit("browser_error", {"error": str(exc)})
        finally:
            try:
                if self.context:
                    self.context.close()
                elif browser:
                    browser.close()
            except Exception:
                pass
            if self.status != "failed":
                self.status = "stopped"
            self._ready.set()

    def _wait_for_operator(self):
        while self.operator_hold:
            self._hold_changed.clear()
            self._hold_changed.wait(1)

    def _execute(self, command: dict):
        self._wait_for_operator()
        action = command.get("action")
        if action == "goto":
            url = command["url"]
            bad = self.scope.check_targets([url])
            if bad:
                raise ScopeViolation(", ".join(bad))
            self.page.goto(url, wait_until="domcontentloaded", timeout=30_000)
            self.current_url = self.page.url
            return {"url": self.current_url}
        if action == "click":
            self.page.click(command["selector"], timeout=10_000)
            return {"clicked": command["selector"]}
        if action == "fill":
            # Values are intentionally omitted from events/results.
            self.page.fill(command["selector"], command["value"], timeout=10_000)
            return {"filled": command["selector"]}
        if action == "press":
            self.page.press(command["selector"], command["key"], timeout=10_000)
            return {"pressed": command["key"]}
        if action == "wait":
            milliseconds = min(max(0, int(command.get("milliseconds", 500))), 10_000)
            self.page.wait_for_timeout(milliseconds)
            return {"waited": milliseconds}
        if action == "screenshot":
            content = self.page.screenshot(full_page=True)
            artifact = self.store.put(content, "browser-screenshot", {"browser_id": self.id})
            self.emit("browser_artifact", {"kind": "screenshot", "artifact_id": artifact.id, "url": self.page.url})
            return {"artifact_id": artifact.id, "url": self.page.url}
        if action == "content":
            content = self.page.content()
            artifact = self.store.put(content, "browser-dom", {"browser_id": self.id})
            self.emit("browser_artifact", {"kind": "dom", "artifact_id": artifact.id, "url": self.page.url})
            return {"artifact_id": artifact.id, "preview": content[:4000]}
        if action == "cookies":
            content = json.dumps(self.context.cookies(), ensure_ascii=False)
            artifact = self.store.put(content, "browser-cookies", {"browser_id": self.id})
            self.emit("browser_artifact", {"kind": "cookies", "artifact_id": artifact.id, "url": self.page.url})
            return {"artifact_id": artifact.id}
        if action == "evaluate":
            result = self.page.evaluate(command["script"])
            text = json.dumps(result, ensure_ascii=False, default=str)
            return {"result": text[:8000]}
        if action == "url":
            return {"url": self.page.url}
        raise BrowserError(f"unsupported browser action: {action}")

    def execute(self, command: dict, timeout: float = 120):
        if self.status != "running":
            raise BrowserError(self.error or "browser is not running")
        result = queue.Queue(maxsize=1)
        self._commands.put((command, result))
        ok, value = result.get(timeout=timeout)
        if ok:
            self.current_url = self.page.url
            return value
        raise value

    def take_over(self) -> None:
        if self.headless:
            raise BrowserError("operator takeover requires a headed browser session")
        self.operator_hold = True
        self._hold_changed.set()
        self.emit("browser_takeover", {"url": self.current_url})

    def hand_back(self) -> None:
        self.operator_hold = False
        self._hold_changed.set()
        self.emit("browser_handback", {"url": self.current_url})

    def stop(self, timeout: float = 10) -> None:
        if self.status in {"stopped", "failed", "created"}:
            return
        self.status = "stopping"
        self.operator_hold = False
        self._hold_changed.set()
        self._thread.join(timeout)
        self.emit("browser_stopped", {"url": self.current_url})

    def snapshot(self) -> dict:
        return {
            "id": self.id, "status": self.status, "url": self.current_url,
            "headless": self.headless, "operator_hold": self.operator_hold,
            "error": self.error,
        }
