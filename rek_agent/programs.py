"""Versioned bug-bounty program and engagement profiles.

Secret values are resolved from environment variables at execution time. Profile
JSON contains only their environment-variable names and non-secret role metadata.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

from .safety import ScopeGate, hostname


class ProfileError(ValueError):
    pass


class ExecutionProfile(str, Enum):
    PASSIVE = "passive"
    EXTERNAL = "external"
    ACTIVE = "active"
    AUTHENTICATED = "authenticated"
    SOURCE_ASSISTED = "source_assisted"
    EXPLOIT_VALIDATION = "exploit_validation"
    COMPREHENSIVE = "comprehensive"


ACTIVE_PROFILES = {
    ExecutionProfile.ACTIVE, ExecutionProfile.AUTHENTICATED,
    ExecutionProfile.EXPLOIT_VALIDATION, ExecutionProfile.COMPREHENSIVE,
}
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HTTP_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"}


@dataclass
class RatePolicy:
    requests_per_second: float = 2.0
    concurrency: int = 3
    max_requests: int = 10_000
    time_window: str = ""

    def __post_init__(self):
        if not 0 < self.requests_per_second <= 1000:
            raise ProfileError("requests_per_second must be between 0 and 1000")
        if not 1 <= self.concurrency <= 100:
            raise ProfileError("concurrency must be between 1 and 100")
        if not 1 <= self.max_requests <= 10_000_000:
            raise ProfileError("max_requests is outside supported bounds")

    @property
    def noise_profile(self) -> str:
        if self.requests_per_second <= 0.5:
            return "quiet"
        if self.requests_per_second >= 10:
            return "aggressive"
        return "balanced"


@dataclass
class IdentityContext:
    id: str
    role: str = "user"
    tenant: str = ""
    headers_env: str = ""
    cookies_env: str = ""
    storage_state_env: str = ""
    objects: list[str] = field(default_factory=list)
    notes: str = ""

    def __post_init__(self):
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", self.id or ""):
            raise ProfileError("identity id must be a short identifier")
        self.objects = sorted({str(value) for value in self.objects})
        for value in (self.headers_env, self.cookies_env, self.storage_state_env):
            if value and not ENV_NAME.fullmatch(value):
                raise ProfileError("secret environment variable names are invalid")

    @staticmethod
    def _json_env(name: str, expected: str):
        if not name:
            return {}
        raw = os.environ.get(name)
        if raw is None:
            raise ProfileError(f"required identity environment variable is missing: {name}")
        if len(raw) > 128 * 1024:
            raise ProfileError(f"identity environment variable is too large: {name}")
        try:
            value = json.loads(raw)
        except ValueError as exc:
            raise ProfileError(f"{name} must contain a JSON {expected}") from exc
        if expected == "object" and not isinstance(value, dict):
            raise ProfileError(f"{name} must contain a JSON object")
        return value

    def headers(self) -> dict:
        value = self._json_env(self.headers_env, "object")
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
            raise ProfileError("identity headers must map strings to strings")
        return value

    def cookies(self) -> dict:
        value = self._json_env(self.cookies_env, "object")
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
            raise ProfileError("identity cookies must map strings to strings")
        return value

    def storage_state(self) -> dict:
        return self._json_env(self.storage_state_env, "object")


@dataclass
class EngagementProfile:
    target: str
    in_scope: list[str]
    out_of_scope: list[str] = field(default_factory=list)
    execution: ExecutionProfile = ExecutionProfile.ACTIVE
    allowed_methods: set[str] = field(default_factory=set)
    prohibited_methods: set[str] = field(default_factory=set)
    rate: RatePolicy = field(default_factory=RatePolicy)
    request_headers_env: str = ""
    identities: list[IdentityContext] = field(default_factory=list)
    approved_callbacks: list[str] = field(default_factory=list)
    source_repositories: list[str] = field(default_factory=list)
    supplied_binaries: list[str] = field(default_factory=list)
    notes: str = ""
    source: dict = field(default_factory=dict)
    version: int = 1

    def __post_init__(self):
        self.target = (self.target or "").strip()
        if not self.target:
            raise ProfileError("target is required")
        self.in_scope = self._entries(self.in_scope, "in_scope")
        self.out_of_scope = self._entries(self.out_of_scope, "out_of_scope", required=False)
        if not self.in_scope:
            raise ProfileError("at least one positive in-scope entry is required")
        if not isinstance(self.execution, ExecutionProfile):
            self.execution = ExecutionProfile(str(self.execution))
        self.allowed_methods = {m.upper() for m in self.allowed_methods}
        self.prohibited_methods = {m.upper() for m in self.prohibited_methods}
        if self.allowed_methods & self.prohibited_methods:
            raise ProfileError("a method cannot be both allowed and prohibited")
        if self.request_headers_env and not ENV_NAME.fullmatch(self.request_headers_env):
            raise ProfileError("request headers environment variable name is invalid")
        if self.execution == ExecutionProfile.AUTHENTICATED and not self.identities:
            raise ProfileError("authenticated profile requires identity contexts")
        if len({identity.id for identity in self.identities}) != len(self.identities):
            raise ProfileError("identity ids must be unique")
        self.approved_callbacks = self._entries(self.approved_callbacks, "approved_callbacks", required=False)
        if self.version < 1:
            raise ProfileError("profile version must be positive")

    @staticmethod
    def _entries(values, name, required=True):
        if not isinstance(values, (list, tuple, set)):
            raise ProfileError(f"{name} must be a list")
        output = []
        for value in values:
            if not isinstance(value, str) or not value.strip():
                raise ProfileError(f"{name} entries must be nonempty strings")
            value = value.strip()
            try:
                try:
                    normalized = str(ipaddress.ip_network(value, strict=False))
                except ValueError:
                    normalized = hostname(value)
            except ValueError as exc:
                raise ProfileError(f"invalid {name} entry {value!r}: {exc}") from exc
            output.append(normalized)
        if required and not output:
            raise ProfileError(f"{name} cannot be empty")
        return sorted(dict.fromkeys(output))

    @classmethod
    def for_target(cls, target: str, execution: ExecutionProfile = ExecutionProfile.ACTIVE):
        return cls(target=target, in_scope=[target], execution=execution)

    @property
    def allows_active(self) -> bool:
        return self.execution in ACTIVE_PROFILES

    @property
    def allows_shell(self) -> bool:
        return self.execution in {
            ExecutionProfile.EXPLOIT_VALIDATION, ExecutionProfile.COMPREHENSIVE,
            ExecutionProfile.SOURCE_ASSISTED,
        }

    @property
    def allows_browser(self) -> bool:
        return self.execution in {
            ExecutionProfile.AUTHENTICATED, ExecutionProfile.EXPLOIT_VALIDATION,
            ExecutionProfile.COMPREHENSIVE,
        }

    def allows_method(self, method: str) -> bool:
        method = method.upper()
        if method in self.prohibited_methods:
            return False
        return not self.allowed_methods or method in self.allowed_methods

    def identity(self, identity_id: str) -> IdentityContext:
        for identity in self.identities:
            if identity.id == identity_id:
                return identity
        raise ProfileError(f"unknown identity: {identity_id}")

    def request_headers(self) -> dict:
        value = IdentityContext._json_env(self.request_headers_env, "object")
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
            raise ProfileError("request headers must map strings to strings")
        if any(any(c in f"{k}{v}" for c in "\r\n") for k, v in value.items()):
            raise ProfileError("request headers cannot contain newlines")
        return value

    def scope_gate(self) -> ScopeGate:
        gate = ScopeGate.from_entries(self.in_scope, self.out_of_scope)
        if not gate.enforcing:
            raise ProfileError("profile could not create a positive scope")
        return gate

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "in_scope": self.in_scope,
            "out_of_scope": self.out_of_scope,
            "execution": self.execution.value,
            "allowed_methods": sorted(self.allowed_methods),
            "prohibited_methods": sorted(self.prohibited_methods),
            "rate": {
                "requests_per_second": self.rate.requests_per_second,
                "concurrency": self.rate.concurrency,
                "max_requests": self.rate.max_requests,
                "time_window": self.rate.time_window,
            },
            "request_headers_env": self.request_headers_env,
            "identities": [
                {
                    "id": identity.id, "role": identity.role, "tenant": identity.tenant,
                    "headers_env": identity.headers_env, "cookies_env": identity.cookies_env,
                    "storage_state_env": identity.storage_state_env, "objects": identity.objects,
                    "notes": identity.notes,
                }
                for identity in self.identities
            ],
            "approved_callbacks": self.approved_callbacks,
            "source_repositories": self.source_repositories,
            "supplied_binaries": self.supplied_binaries,
            "notes": self.notes,
            "source": self.source,
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, value: dict) -> "EngagementProfile":
        if not isinstance(value, dict):
            raise ProfileError("profile must be a JSON object")
        try:
            rate_value = value.get("rate", {})
            rate = RatePolicy(
                requests_per_second=float(rate_value.get("requests_per_second", 2.0)),
                concurrency=int(rate_value.get("concurrency", 3)),
                max_requests=int(rate_value.get("max_requests", 10_000)),
                time_window=str(rate_value.get("time_window", "")),
            )
            return cls(
                target=value["target"], in_scope=value["in_scope"],
                out_of_scope=value.get("out_of_scope", []),
                execution=ExecutionProfile(value.get("execution", "active")),
                allowed_methods=set(value.get("allowed_methods", [])),
                prohibited_methods=set(value.get("prohibited_methods", [])),
                rate=rate,
                request_headers_env=str(value.get("request_headers_env", "")),
                identities=[IdentityContext(**item) for item in value.get("identities", [])],
                approved_callbacks=value.get("approved_callbacks", []),
                source_repositories=list(value.get("source_repositories", [])),
                supplied_binaries=list(value.get("supplied_binaries", [])),
                notes=str(value.get("notes", "")), source=dict(value.get("source", {})),
                version=int(value.get("version", 1)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ProfileError):
                raise
            raise ProfileError(f"invalid engagement profile: {exc}") from exc

    @classmethod
    def from_file(cls, path: str | Path) -> "EngagementProfile":
        path = Path(path)
        if path.is_symlink() or not path.is_file():
            raise ProfileError("profile must be a regular non-symlink file")
        raw = path.read_bytes()
        if len(raw) > 1024 * 1024:
            raise ProfileError("profile exceeds 1 MiB")
        try:
            document = json.loads(raw)
        except ValueError as exc:
            raise ProfileError("profile is not valid JSON") from exc
        if "in_scope" in document and "target" in document:
            return cls.from_dict(document)
        return cls.from_program_document(document)

    def save(self, path: str | Path, overwrite: bool = False) -> Path:
        path = Path(path)
        if path.is_symlink():
            raise ProfileError("profile output must not be a symlink")
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(self.to_dict(), stream, indent=2, ensure_ascii=False)
        return path

    @classmethod
    def from_program_document(cls, document: dict, platform: str = "auto") -> "EngagementProfile":
        if not isinstance(document, dict):
            raise ProfileError("program document must be an object")
        target = document.get("target") or document.get("handle") or document.get("name")
        scopes = document.get("targets") if isinstance(document.get("targets"), dict) else document
        if "program" in document and isinstance(document["program"], dict):
            target = target or document["program"].get("handle") or document["program"].get("name")
            scopes = document["program"].get("scope", scopes)
        in_scope = _scope_entries(scopes, True)
        out_scope = _scope_entries(scopes, False)
        if not target or not in_scope:
            raise ProfileError("could not identify target and positive scope in program document")
        methods = set()
        policy_text = json.dumps(document.get("policy", document.get("rules", ""))).lower()
        for method in HTTP_METHODS:
            if f"no {method.lower()}" in policy_text or f"prohibit {method.lower()}" in policy_text:
                methods.add(method)
        source = {
            "platform": platform,
            "document_sha256": hashlib.sha256(
                json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
            "retrieved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        return cls(
            target=str(target), in_scope=in_scope, out_of_scope=out_scope,
            prohibited_methods=methods, source=source,
            notes=str(document.get("policy", document.get("rules", "")))[:100_000],
        )

    def diff(self, newer: "EngagementProfile") -> dict:
        if not isinstance(newer, EngagementProfile):
            raise ProfileError("compare with another engagement profile")
        return {
            "target_changed": self.target != newer.target,
            "in_scope_added": sorted(set(newer.in_scope) - set(self.in_scope)),
            "in_scope_removed": sorted(set(self.in_scope) - set(newer.in_scope)),
            "out_of_scope_added": sorted(set(newer.out_of_scope) - set(self.out_of_scope)),
            "out_of_scope_removed": sorted(set(self.out_of_scope) - set(newer.out_of_scope)),
            "execution_changed": self.execution.value != newer.execution.value,
            "methods_changed": self.allowed_methods != newer.allowed_methods or self.prohibited_methods != newer.prohibited_methods,
            "rate_changed": self.rate != newer.rate,
            "identity_ids_added": sorted({i.id for i in newer.identities} - {i.id for i in self.identities}),
            "identity_ids_removed": sorted({i.id for i in self.identities} - {i.id for i in newer.identities}),
        }


def _scope_entries(scope: dict, in_scope: bool) -> list[str]:
    if not isinstance(scope, dict):
        return []
    keys = ["in_scope"] if in_scope else ["out_of_scope"]
    entries = []
    for key in keys:
        values = scope.get(key, [])
        if isinstance(values, dict):
            values = list(values.values())
        if not isinstance(values, list):
            continue
        for item in values:
            value = None
            if isinstance(item, str):
                value = item
            elif isinstance(item, dict):
                attributes = item.get("attributes", item)
                value = (
                    attributes.get("asset_identifier") or attributes.get("target")
                    or attributes.get("name") or attributes.get("host")
                    or attributes.get("uri") or attributes.get("url")
                )
                eligible = attributes.get("eligible_for_submission", attributes.get("eligible", True))
                if in_scope and eligible is False:
                    continue
            if value:
                entries.append(str(value))
    # Bugcrowd and custom profiles may use a flat scope list with in_scope flags.
    flat = scope.get("scope", [])
    if isinstance(flat, list):
        for item in flat:
            if not isinstance(item, dict) or bool(item.get("in_scope", item.get("inScope", True))) != in_scope:
                continue
            value = item.get("target") or item.get("name") or item.get("host") or item.get("url")
            if value:
                entries.append(str(value))
    return sorted(dict.fromkeys(entries))
