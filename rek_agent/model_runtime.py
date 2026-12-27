"""Runtime model selection for the local console.

Non-secret selections may use ~/.rek/agent.json. Browser-supplied API keys are
placed only in this process's environment; this module never writes credentials.
"""
from __future__ import annotations

import os
from typing import Optional

import requests

from .config import AgentConfig

_ENV_SELECTION_KEYS = (
    "REK_LLM_PROVIDER", "REK_LLM_MODEL", "REK_LLM_BASE_URL", "REK_LLM_API_KEY_ENV",
)
_PROVIDER_DEFAULTS = {
    "local": ("ollama", "http://127.0.0.1:11434", ""),
    "ollama": ("ollama", "http://127.0.0.1:11434", ""),
    "openrouter": ("openai", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
    "openai": ("openai", "https://api.openai.com/v1", "OPENAI_API_KEY"),
    "anthropic": ("anthropic", "https://api.anthropic.com", "ANTHROPIC_API_KEY"),
    # NVIDIA build.nvidia.com is OpenAI-compatible; pick any catalog model.
    "nvidia": ("openai", "https://integrate.api.nvidia.com/v1", "NVIDIA_API_KEY"),
}
_MODEL_DEFAULTS = {
    "anthropic": "claude-sonnet-5-5",
    "nvidia": "moonshotai/kimi-k3.1-pro",
}


def local_models(base_url: str = "http://127.0.0.1:11434") -> list[str]:
    try:
        response = requests.get(base_url.rstrip("/") + "/api/tags", timeout=(0.5, 1.5))
        if response.status_code != 200:
            return []
        data = response.json()
        return sorted({str(item.get("name")) for item in data.get("models", []) if item.get("name")})
    except (requests.RequestException, ValueError, TypeError):
        return []


def resolve_working_llm_client(on_event=None, timeout: int = 180):
    """Build an LLMClient bound to an actually reachable model (process memory/env only).

    Ensures auto-profile selection runs and corrects stale Ollama model names (such as
    default llama3.1 when only qwen3 is installed) to an installed model.
    """
    from .config import Profile
    from .providers import LLMClient

    try:
        configure({"profile": "auto"})
    except ValueError:
        pass
    cfg = AgentConfig.load()
    fixed_profiles = {}
    for name, prof in list(cfg.profiles.items()):
        if prof.provider != "ollama":
            continue
        available = local_models(prof.base_url)
        if available and prof.model not in available:
            preferred = next((m for m in available if "32k" in m.lower()), available[0])
            fixed_profiles[name] = Profile(
                name=prof.name, provider=prof.provider, model=preferred,
                base_url=prof.base_url, api_key_env=prof.api_key_env, extra_headers=prof.extra_headers,
            )
    for name, prof in fixed_profiles.items():
        cfg.profiles[name] = prof
    return LLMClient(cfg, timeout=timeout, on_event=on_event)


def status() -> dict:
    config = AgentConfig.load()
    active = config.resolve_chain()
    return {
        "active": [
            {"name": profile.name, "provider": profile.provider, "model": profile.model,
             "base_url": profile.base_url, "has_key": bool(profile.api_key)}
            for profile in active
        ],
        "profiles": [
            {"name": profile.name, "provider": profile.provider, "model": profile.model,
             "base_url": profile.base_url, "has_key": bool(profile.api_key)}
            for profile in config.profiles.values()
        ],
        "local_models": local_models(),
        "credential_storage": "process memory only; keys are never saved by the console",
    }


def _set_env_profile(provider: str, model: str, base_url: str, key_env: str = "") -> None:
    os.environ["REK_LLM_PROVIDER"] = provider
    os.environ["REK_LLM_MODEL"] = model
    os.environ["REK_LLM_BASE_URL"] = base_url
    os.environ["REK_LLM_PROFILE"] = "env"
    if key_env:
        os.environ["REK_LLM_API_KEY_ENV"] = key_env
    else:
        os.environ.pop("REK_LLM_API_KEY_ENV", None)


def configure(body: dict) -> dict:
    requested = str(body.get("profile") or body.get("provider") or "auto").strip().lower()
    model = str(body.get("model") or "").strip()
    base_url = str(body.get("base_url") or "").strip()
    api_key = str(body.get("api_key") or "")
    config = AgentConfig.load()

    if requested == "auto":
        if (
            any(os.environ.get(key) for key in _ENV_SELECTION_KEYS)
            or os.environ.get("REK_LLM_PROFILE") or config.chain != ["local"]
        ):
            return status()
        for candidate, env_name in (
            ("nvidia", "NVIDIA_API_KEY"),
            ("openrouter", "OPENROUTER_API_KEY"),
            ("openai", "OPENAI_API_KEY"),
            ("anthropic", "ANTHROPIC_API_KEY"),
        ):
            if os.environ.get(env_name):
                requested = candidate
                break
        else:
            requested = "local"

    if requested in config.profiles and requested not in _PROVIDER_DEFAULTS:
        for key in _ENV_SELECTION_KEYS:
            os.environ.pop(key, None)
        os.environ["REK_LLM_PROFILE"] = requested
        return status()

    if requested not in _PROVIDER_DEFAULTS:
        raise ValueError("provider must be auto, local, ollama, nvidia, openrouter, openai, or anthropic")

    provider, default_base, default_key_env = _PROVIDER_DEFAULTS[requested]
    base_url = base_url or default_base
    if provider == "ollama":
        available = local_models(base_url)
        preferred = next((name for name in available if "32k" in name.lower()), available[0] if available else "")
        model = model or preferred or config.profiles["local"].model
        _set_env_profile(provider, model, base_url)
        return status()

    key_env = default_key_env
    if api_key:
        os.environ[key_env] = api_key
    if not os.environ.get(key_env):
        raise ValueError(f"an API key is required for {requested}; enter it or choose auto/local")
    if not model:
        model = (
            config.profiles[requested].model if requested in config.profiles
            else _MODEL_DEFAULTS.get(requested, "")
        )
    if not model:
        raise ValueError("model is required for a remote provider")
    from .config import Profile
    Profile(name="console-selection", provider=provider, model=model, base_url=base_url, api_key_env=key_env)
    _set_env_profile(provider, model, base_url, key_env)
    return status()
