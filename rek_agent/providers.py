"""Unified multi-provider LLM client with tool calling and a fallback chain.

One canonical message/response shape (Anthropic-style content blocks) is used
internally; each backend converts to and from its own wire format. Supported
backends: ``anthropic`` (native Messages API), ``openai`` (any OpenAI-compatible
/chat/completions endpoint, incl. OpenRouter / LM Studio / vLLM / xAI / Groq),
and ``ollama`` (/api/chat).

Canonical messages::

    {"role": "user"|"assistant", "content": [ <block>, ... ]}

Blocks::

    {"type": "text", "text": "..."}
    {"type": "tool_use", "id": "...", "name": "...", "input": {...}}
    {"type": "tool_result", "tool_use_id": "...", "content": "...", "is_error": bool}

Tool specs (provider-neutral)::

    {"name": "...", "description": "...", "input_schema": {json-schema object}}

``LLMClient.chat`` returns an :class:`LLMResponse`.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

import requests

from .config import AgentConfig, Profile


class ProviderError(RuntimeError):
    """A single backend failed; the chain may still recover."""


class AllProvidersFailed(RuntimeError):
    """Every profile in the chain failed."""


@dataclass
class LLMResponse:
    text: str = ""
    tool_calls: List[dict] = field(default_factory=list)  # [{id,name,input}]
    stop_reason: str = "stop"  # "stop" | "tool_use" | "length"
    profile: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    raw: Optional[dict] = None

    @property
    def wants_tools(self) -> bool:
        return bool(self.tool_calls)

    def assistant_message(self) -> dict:
        """The canonical assistant turn to append to history."""
        content: List[dict] = []
        if self.text:
            content.append({"type": "text", "text": self.text})
        for tc in self.tool_calls:
            content.append(
                {"type": "tool_use", "id": tc["id"], "name": tc["name"], "input": tc["input"]}
            )
        return {"role": "assistant", "content": content}


# --------------------------------------------------------------------------
# message helpers
# --------------------------------------------------------------------------
def user_text(text: str) -> dict:
    return {"role": "user", "content": [{"type": "text", "text": text}]}


def tool_results_message(results: List[dict]) -> dict:
    """results: [{tool_use_id, content, is_error?}] -> one canonical user turn."""
    blocks = []
    for r in results:
        blocks.append(
            {
                "type": "tool_result",
                "tool_use_id": r["tool_use_id"],
                "content": r.get("content", ""),
                "is_error": bool(r.get("is_error")),
            }
        )
    return {"role": "user", "content": blocks}


def _text_of(block_list: List[dict]) -> str:
    return "\n".join(b.get("text", "") for b in block_list if b.get("type") == "text")


# --------------------------------------------------------------------------
# backends
# --------------------------------------------------------------------------
class _Backend:
    def __init__(self, profile: Profile, timeout: int):
        self.profile = profile
        self.timeout = timeout

    def chat(self, system: str, messages: List[dict], tools: List[dict]) -> LLMResponse:
        raise NotImplementedError


class _Anthropic(_Backend):
    def chat(self, system, messages, tools):
        p = self.profile
        key = p.api_key
        if not key:
            raise ProviderError(f"{p.name}: set ${p.api_key_env} for Anthropic")
        url = p.base_url.rstrip("/") + "/v1/messages"
        headers = {
            "x-api-key": key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
            **p.extra_headers,
        }
        body = {
            "model": p.model,
            "max_tokens": 4096,
            "system": system,
            "messages": [_to_anthropic_msg(m) for m in messages],
        }
        if tools:
            body["tools"] = [
                {"name": t["name"], "description": t["description"], "input_schema": t["input_schema"]}
                for t in tools
            ]
        data = _post(url, headers, body, self.timeout)
        resp = LLMResponse(profile=p.name, raw=data)
        for block in data.get("content", []):
            if block.get("type") == "text":
                resp.text += block.get("text", "")
            elif block.get("type") == "tool_use":
                resp.tool_calls.append(
                    {"id": block["id"], "name": block["name"], "input": block.get("input", {})}
                )
        resp.stop_reason = "tool_use" if resp.tool_calls else data.get("stop_reason", "stop")
        usage = data.get("usage", {})
        resp.input_tokens = usage.get("input_tokens", 0)
        resp.output_tokens = usage.get("output_tokens", 0)
        return resp


class _OpenAI(_Backend):
    """OpenAI-compatible /chat/completions (also OpenRouter, LM Studio, vLLM...)."""

    def chat(self, system, messages, tools):
        p = self.profile
        url = p.base_url.rstrip("/") + "/chat/completions"
        headers = {"content-type": "application/json", **p.extra_headers}
        if p.api_key:
            headers["Authorization"] = f"Bearer {p.api_key}"
        wire = [{"role": "system", "content": system}]
        for m in messages:
            wire.extend(_to_openai_msgs(m))
        body = {"model": p.model, "messages": wire, "max_tokens": 4096}
        # NVIDIA NIM reasoning models spend max_tokens on reasoning_content before content;
        # disable template thinking by default on NIM so tool/JSON calls emit content reliably.
        import os as _os
        if "integrate.api.nvidia.com" in (p.base_url or "") and str(_os.environ.get("REK_NIM_ENABLE_THINKING", "0")).lower() not in {"1", "true", "yes", "on"}:
            body["chat_template_kwargs"] = {"enable_thinking": False}
            body["max_tokens"] = 8192
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t["description"],
                        "parameters": t["input_schema"],
                    },
                }
                for t in tools
            ]
        data = _post(url, headers, body, self.timeout)
        return _parse_openai(data, p.name)


class _Ollama(_Backend):
    """Local Ollama /api/chat. Tool support depends on the model."""

    def chat(self, system, messages, tools):
        p = self.profile
        url = p.base_url.rstrip("/") + "/api/chat"
        wire = [{"role": "system", "content": system}]
        for m in messages:
            wire.extend(_to_ollama_msgs(m))
        body = {"model": p.model, "messages": wire, "stream": False}
        import os as _os
        _think_env = str(_os.environ.get("REK_OLLAMA_THINK") or "").strip().lower()
        if _think_env in {"0", "false", "no", "off"}:
            body["think"] = False
        elif _think_env in {"1", "true", "yes", "on"}:
            body["think"] = True
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t["description"],
                        "parameters": t["input_schema"],
                    },
                }
                for t in tools
            ]
        data = _post(url, {"content-type": "application/json"}, body, self.timeout)
        msg = data.get("message", {}) or {}
        resp = LLMResponse(profile=p.name, raw=data)
        resp.text = msg.get("content", "") or ""
        for i, tc in enumerate(msg.get("tool_calls", []) or []):
            fn = tc.get("function", {})
            args = fn.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {}
            resp.tool_calls.append(
                {"id": tc.get("id") or f"call_{i}", "name": fn.get("name", ""), "input": args}
            )
        resp.stop_reason = "tool_use" if resp.tool_calls else "stop"
        resp.input_tokens = data.get("prompt_eval_count", 0)
        resp.output_tokens = data.get("eval_count", 0)
        return resp


_BACKENDS = {"anthropic": _Anthropic, "openai": _OpenAI, "ollama": _Ollama}


# --------------------------------------------------------------------------
# wire-format converters
# --------------------------------------------------------------------------
def _to_anthropic_msg(m: dict) -> dict:
    # Canonical form already matches Anthropic; pass blocks through.
    return {"role": m["role"], "content": m["content"]}


def _to_openai_msgs(m: dict) -> List[dict]:
    """Canonical turn -> one or more OpenAI-style messages."""
    role = m["role"]
    blocks = m["content"]
    if role == "assistant":
        text = _text_of(blocks)
        tool_calls = [
            {
                "id": b["id"],
                "type": "function",
                "function": {"name": b["name"], "arguments": json.dumps(b.get("input", {}))},
            }
            for b in blocks
            if b.get("type") == "tool_use"
        ]
        out: dict = {"role": "assistant", "content": text or None}
        if tool_calls:
            out["tool_calls"] = tool_calls
        return [out]
    # user turn: text and/or tool_result blocks
    tool_results = [b for b in blocks if b.get("type") == "tool_result"]
    if tool_results:
        msgs = []
        for b in tool_results:
            content = b.get("content", "")
            if b.get("is_error"):
                content = f"[tool error] {content}"
            msgs.append(
                {"role": "tool", "tool_call_id": b["tool_use_id"], "content": str(content)}
            )
        text = _text_of(blocks)
        if text:
            msgs.append({"role": "user", "content": text})
        return msgs
    return [{"role": "user", "content": _text_of(blocks)}]


def _to_ollama_msgs(m: dict) -> List[dict]:
    """Like the OpenAI shape, but Ollama wants tool-call arguments as an OBJECT
    (not a JSON string) and tool results carry the tool name, not an id."""
    role = m["role"]
    blocks = m["content"]
    if role == "assistant":
        text = _text_of(blocks)
        tool_calls = [
            {"function": {"name": b["name"], "arguments": b.get("input", {})}}
            for b in blocks
            if b.get("type") == "tool_use"
        ]
        out: dict = {"role": "assistant", "content": text}
        if tool_calls:
            out["tool_calls"] = tool_calls
        return [out]
    tool_results = [b for b in blocks if b.get("type") == "tool_result"]
    if tool_results:
        msgs = []
        for b in tool_results:
            content = b.get("content", "")
            if b.get("is_error"):
                content = f"[tool error] {content}"
            msgs.append({"role": "tool", "content": str(content)})
        text = _text_of(blocks)
        if text:
            msgs.append({"role": "user", "content": text})
        return msgs
    return [{"role": "user", "content": _text_of(blocks)}]


def _parse_openai(data: dict, profile_name: str) -> LLMResponse:
    resp = LLMResponse(profile=profile_name, raw=data)
    choices = data.get("choices", [])
    if not choices:
        return resp
    msg = choices[0].get("message", {}) or {}
    resp.text = msg.get("content") or ""
    for i, tc in enumerate(msg.get("tool_calls", []) or []):
        fn = tc.get("function", {})
        args = fn.get("arguments", "{}")
        if isinstance(args, str):
            try:
                args = json.loads(args or "{}")
            except ValueError:
                args = {}
        resp.tool_calls.append(
            {"id": tc.get("id") or f"call_{i}", "name": fn.get("name", ""), "input": args}
        )
    resp.stop_reason = "tool_use" if resp.tool_calls else (choices[0].get("finish_reason") or "stop")
    usage = data.get("usage", {}) or {}
    resp.input_tokens = usage.get("prompt_tokens", 0)
    resp.output_tokens = usage.get("completion_tokens", 0)
    return resp


def _post(url: str, headers: dict, body: dict, timeout: int) -> dict:
    try:
        r = requests.post(url, headers=headers, json=body, timeout=timeout)
    except requests.RequestException as e:
        raise ProviderError(f"request to {url} failed: {e}") from e
    if r.status_code >= 400:
        snippet = (r.text or "")[:400]
        raise ProviderError(f"{url} -> HTTP {r.status_code}: {snippet}")
    try:
        return r.json()
    except ValueError as e:
        raise ProviderError(f"{url}: non-JSON response") from e


# --------------------------------------------------------------------------
# client
# --------------------------------------------------------------------------
class LLMClient:
    """Walks the configured profile chain, failing over on ProviderError."""

    def __init__(
        self,
        config: Optional[AgentConfig] = None,
        timeout: int = 120,
        on_event: Optional[Callable[[str, dict], None]] = None,
    ):
        self.config = config or AgentConfig.load()
        self.timeout = timeout
        self.on_event = on_event or (lambda kind, data: None)
        self.total_input_tokens = 0
        self.total_output_tokens = 0

    def chat(self, system: str, messages: List[dict], tools: Optional[List[dict]] = None) -> LLMResponse:
        tools = tools or []
        errors = []
        for profile in self.config.resolve_chain():
            backend_cls = _BACKENDS.get(profile.provider)
            if not backend_cls:
                errors.append(f"{profile.name}: unknown provider {profile.provider}")
                continue
            self.on_event("llm_try", {"profile": profile.name, "model": profile.model})
            try:
                resp = backend_cls(profile, self.timeout).chat(system, messages, tools)
            except ProviderError as e:
                errors.append(str(e))
                self.on_event("llm_fallback", {"profile": profile.name, "error": str(e)})
                continue
            self.total_input_tokens += resp.input_tokens
            self.total_output_tokens += resp.output_tokens
            self.on_event(
                "llm_ok",
                {
                    "profile": profile.name,
                    "stop_reason": resp.stop_reason,
                    "tool_calls": [t["name"] for t in resp.tool_calls],
                },
            )
            return resp
        raise AllProvidersFailed("; ".join(errors) or "no usable profile in chain")
