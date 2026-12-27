"""Model configuration for the REK adaptive agent.

Design rules (carried over from research_config.py):
  * API keys are NEVER written to disk. A profile stores only the *name* of the
    environment variable that holds its key (``api_key_env``).
  * A base URL that embeds credentials or query/fragment data is rejected.
  * Everything is overridable from the environment so a run can be driven from a
    plain terminal session without touching any config file.

A *profile* names one model endpoint. A *chain* is an ordered list of profile
names; the client tries them in order and fails over to the next on error.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional

CONFIG_DIR = Path(os.environ.get("REK_HOME", os.path.expanduser("~/.rek")))
CONFIG_PATH = CONFIG_DIR / "agent.json"
MAX_CONFIG_BYTES = 256 * 1024

VALID_PROVIDERS = {"anthropic", "openai", "ollama"}

# Built-in profiles. Models are overridable; these are sane, current defaults.
BUILTIN_PROFILES: Dict[str, dict] = {
    "local": {
        "provider": "ollama",
        "model": "llama3.1",
        "base_url": "http://127.0.0.1:11434",
        "api_key_env": None,
    },
    "claude": {
        "provider": "anthropic",
        "model": "claude-sonnet-5-5",
        "base_url": "https://api.anthropic.com",
        "api_key_env": "ANTHROPIC_API_KEY",
    },
    "openai": {
        "provider": "openai",
        "model": "gpt-4o-mini",
        "base_url": "https://api.openai.com/v1",
        "api_key_env": "OPENAI_API_KEY",
    },
    "openrouter": {
        "provider": "openai",
        "model": "anthropic/claude-sonnet-4.5",
        "base_url": "https://openrouter.ai/api/v1",
        "api_key_env": "OPENROUTER_API_KEY",
    },
    "nvidia": {
        # NVIDIA's build.nvidia.com API is OpenAI-compatible, so it rides the
        # generic openai backend. Pick any catalog model in the console.
        "provider": "openai",
        "model": "moonshotai/kimi-k3.1-pro",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "api_key_env": "NVIDIA_API_KEY",
    },
    "lmstudio": {
        "provider": "openai",
        "model": "local-model",
        "base_url": "http://127.0.0.1:1234/v1",
        "api_key_env": None,
    },
}

DEFAULT_CHAIN = ["local"]


def _bad_url(url: Optional[str]) -> bool:
    if not url:
        return False
    # Refuse credentials-in-URL and anything that smuggles query/fragment data.
    return ("@" in url) or ("?" in url) or ("#" in url) or (" " in url)


@dataclass
class Profile:
    name: str
    provider: str
    model: str
    base_url: str
    api_key_env: Optional[str] = None
    extra_headers: Dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.provider = (self.provider or "").lower()
        if self.provider not in VALID_PROVIDERS:
            raise ValueError(
                f"profile {self.name!r}: provider must be one of {sorted(VALID_PROVIDERS)}"
            )
        if _bad_url(self.base_url):
            raise ValueError(f"profile {self.name!r}: base_url must not embed credentials")
        if self.provider != "ollama" and not self.model:
            raise ValueError(f"profile {self.name!r}: model is required")

    @property
    def api_key(self) -> Optional[str]:
        """Resolve the key from the environment at call time (never stored)."""
        if not self.api_key_env:
            return None
        return os.environ.get(self.api_key_env)

    def redacted(self) -> dict:
        d = asdict(self)
        d["has_key"] = bool(self.api_key)
        return d


@dataclass
class AgentConfig:
    profiles: Dict[str, Profile]
    chain: List[str]

    # --- construction -----------------------------------------------------
    @classmethod
    def default(cls) -> "AgentConfig":
        profiles = {
            name: Profile(name=name, **spec) for name, spec in BUILTIN_PROFILES.items()
        }
        return cls(profiles=profiles, chain=list(DEFAULT_CHAIN))

    @classmethod
    def load(cls, path: Optional[os.PathLike] = None) -> "AgentConfig":
        """Load built-in profiles, overlay the config file, then the environment."""
        cfg = cls.default()
        p = Path(path) if path else CONFIG_PATH
        if p.is_file() and not p.is_symlink():
            try:
                raw = p.read_bytes()
                if len(raw) <= MAX_CONFIG_BYTES:
                    cfg._overlay_file(json.loads(raw))
            except (OSError, ValueError):
                pass  # a broken config must never crash a run
        cfg._overlay_env()
        return cfg

    def _overlay_file(self, data: dict) -> None:
        if not isinstance(data, dict):
            return
        for name, spec in (data.get("profiles") or {}).items():
            if not isinstance(spec, dict):
                continue
            try:
                self.profiles[name] = Profile(
                    name=name,
                    provider=spec.get("provider", ""),
                    model=spec.get("model", ""),
                    base_url=spec.get("base_url", ""),
                    api_key_env=spec.get("api_key_env"),
                    extra_headers=spec.get("extra_headers") or {},
                )
            except ValueError:
                continue
        chain = data.get("chain")
        if isinstance(chain, list) and chain:
            self.chain = [c for c in chain if isinstance(c, str)]

    def _overlay_env(self) -> None:
        """Env overrides let a terminal session define an ad-hoc profile `env`."""
        prov = os.environ.get("REK_LLM_PROVIDER")
        model = os.environ.get("REK_LLM_MODEL")
        base = os.environ.get("REK_LLM_BASE_URL")
        key_env = os.environ.get("REK_LLM_API_KEY_ENV")
        if any([prov, model, base]):
            base_default = base or "http://127.0.0.1:11434"
            try:
                self.profiles["env"] = Profile(
                    name="env",
                    provider=prov or "ollama",
                    model=model or "llama3.1",
                    base_url=base_default,
                    api_key_env=key_env,
                )
                # An ad-hoc env profile leads the chain unless a chain is set.
                if "REK_LLM_CHAIN" not in os.environ:
                    self.chain = ["env"] + [c for c in self.chain if c != "env"]
            except ValueError:
                pass
        chain_env = os.environ.get("REK_LLM_CHAIN")
        if chain_env:
            self.chain = [c.strip() for c in chain_env.split(",") if c.strip()]
        one = os.environ.get("REK_LLM_PROFILE")
        if one:
            self.chain = [one]

    # --- access -----------------------------------------------------------
    def resolve_chain(self) -> List[Profile]:
        out: List[Profile] = []
        for name in self.chain:
            prof = self.profiles.get(name)
            if prof and prof not in out:
                out.append(prof)
        if not out:  # never hand back an empty chain
            out = [self.profiles.get("local") or next(iter(self.profiles.values()))]
        return out

    def save(self, path: Optional[os.PathLike] = None) -> Path:
        """Persist profiles + chain. Keys are never written (only api_key_env)."""
        p = Path(path) if path else CONFIG_PATH
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "profiles": {
                name: {
                    "provider": pr.provider,
                    "model": pr.model,
                    "base_url": pr.base_url,
                    "api_key_env": pr.api_key_env,
                    "extra_headers": pr.extra_headers,
                }
                for name, pr in self.profiles.items()
                if name not in BUILTIN_PROFILES  # only persist user additions
            },
            "chain": self.chain,
        }
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, p)
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        return p

    def describe(self) -> List[dict]:
        return [self.profiles[n].redacted() for n in self.chain if n in self.profiles]
