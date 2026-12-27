"""Encrypted, content-addressed evidence and exact HTTP replay data."""
from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .graph import KnowledgeGraph


class ArtifactError(RuntimeError):
    pass


@dataclass(frozen=True)
class ArtifactRecord:
    id: str
    kind: str
    path: Path
    size: int
    sha256: str
    created: float


class ArtifactStore:
    """Small local S3-like object store using AES-256-GCM at rest.

    Object IDs are SHA-256 hashes of plaintext. Keys and object metadata never
    leave the configured private root. Callers should avoid target names in
    metadata when a separate redacted index is required.
    """

    MAX_OBJECT = 32 * 1024 * 1024

    def __init__(self, root: str | Path, key_path: Optional[str | Path] = None):
        raw_root = Path(root).expanduser().absolute()
        if raw_root.is_symlink():
            raise ArtifactError("artifact root must not be a symlink")
        self.root = raw_root.resolve()
        self.objects = self.root / "objects"
        self.metadata = self.root / "metadata"
        self.objects.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.metadata.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.root.chmod(0o700)
        except OSError:
            pass
        self.key_path = Path(key_path).expanduser().absolute() if key_path else self.root / "keys" / "artifact.key"
        self.key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.key = self._load_key()

    def _load_key(self) -> bytes:
        if self.key_path.is_symlink():
            raise ArtifactError("artifact key must not be a symlink")
        if self.key_path.exists():
            raw = self.key_path.read_bytes()
            if len(raw) != 32:
                raise ArtifactError("artifact key must contain exactly 32 bytes")
            return raw
        key = AESGCM.generate_key(bit_length=256)
        try:
            fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(key)
        except FileExistsError:
            return self._load_key()
        return key

    def put(self, data: bytes | str, kind: str, metadata: Optional[dict] = None) -> ArtifactRecord:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if not raw:
            raise ArtifactError("empty artifacts are not stored")
        if len(raw) > self.MAX_OBJECT:
            raise ArtifactError(f"artifact exceeds {self.MAX_OBJECT} bytes")
        if not kind or len(kind) > 80 or not kind.replace("_", "").replace("-", "").isalnum():
            raise ArtifactError("invalid artifact kind")
        digest = hashlib.sha256(raw).hexdigest()
        created = time.time()
        record = ArtifactRecord(
            id=digest, kind=kind, path=self.objects / digest[:2] / f"{digest}.rek",
            size=len(raw), sha256=digest, created=created,
        )
        record.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        meta_path = self.metadata / f"{digest}.json"
        if record.path.exists() and meta_path.exists():
            return record
        nonce = os.urandom(12)
        aad = f"rek-artifact-v1:{kind}:{digest}".encode("ascii")
        encrypted = AESGCM(self.key).encrypt(nonce, raw, aad)
        temporary = record.path.with_suffix(f".{uuid.uuid4().hex}.tmp")
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(b"REK1" + nonce + encrypted)
            os.replace(temporary, record.path)
            self._write_json(meta_path, {
                "id": digest, "kind": kind, "size": len(raw), "sha256": digest,
                "created": created, "metadata": metadata or {},
            })
        finally:
            temporary.unlink(missing_ok=True)
        return record

    def _write_json(self, path: Path, value: dict) -> None:
        temporary = path.with_suffix(f".{uuid.uuid4().hex}.tmp")
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(value, stream, ensure_ascii=False, separators=(",", ":"))
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    def _meta(self, artifact_id: str) -> dict:
        if len(artifact_id) != 64 or any(c not in "0123456789abcdef" for c in artifact_id):
            raise ArtifactError("invalid artifact ID")
        path = self.metadata / f"{artifact_id}.json"
        if not path.is_file() or path.is_symlink():
            raise ArtifactError("unknown artifact")
        return json.loads(path.read_text(encoding="utf-8"))

    def get(self, artifact_id: str, expected_kind: Optional[str] = None) -> bytes:
        meta = self._meta(artifact_id)
        kind = meta["kind"]
        if expected_kind and kind != expected_kind:
            raise ArtifactError(f"expected {expected_kind}, found {kind}")
        path = self.objects / artifact_id[:2] / f"{artifact_id}.rek"
        raw = path.read_bytes()
        if len(raw) < 4 + 12 + 16 or raw[:4] != b"REK1":
            raise ArtifactError("invalid artifact envelope")
        nonce, encrypted = raw[4:16], raw[16:]
        aad = f"rek-artifact-v1:{kind}:{artifact_id}".encode("ascii")
        try:
            plaintext = AESGCM(self.key).decrypt(nonce, encrypted, aad)
        except Exception as exc:
            raise ArtifactError("artifact authentication failed") from exc
        if hashlib.sha256(plaintext).hexdigest() != meta["sha256"]:
            raise ArtifactError("artifact digest mismatch")
        return plaintext

    def get_text(self, artifact_id: str, expected_kind: Optional[str] = None) -> str:
        return self.get(artifact_id, expected_kind).decode("utf-8")


class EvidenceRecorder:
    """Persist exact request/response artifacts and a redacted graph index."""

    def __init__(self, graph: KnowledgeGraph, store: ArtifactStore):
        self.graph = graph
        self.store = store

    @staticmethod
    def _redacted_headers(headers: dict) -> dict:
        sensitive = {"authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key"}
        return {
            str(key): ("<redacted>" if str(key).lower() in sensitive else str(value))
            for key, value in (headers or {}).items()
        }

    def record_http(
        self, *, method: str, url: str, request_headers: dict, request_body: bytes,
        status: int, final_url: str, response_headers: dict, response_body: bytes,
        elapsed_ms: float, agent_id: str = "", task_id: str = "",
    ) -> int:
        request_body_artifact = None
        if request_body:
            request_body_artifact = self.store.put(
                request_body, "http-request-body", {"task_id": task_id}
            ).id
        request_artifact = self.store.put(json.dumps({
            "method": method, "url": url, "headers": request_headers,
            "body_artifact": request_body_artifact,
        }, ensure_ascii=False), "http-request", {"task_id": task_id}).id
        response_body_artifact = self.store.put(
            response_body or b"", "http-response-body", {"task_id": task_id}
        ).id if response_body else None
        response_artifact = self.store.put(json.dumps({
            "status": status, "url": final_url, "headers": response_headers,
            "body_artifact": response_body_artifact, "elapsed_ms": elapsed_ms,
        }, ensure_ascii=False), "http-response", {"task_id": task_id}).id
        text = response_body.decode("utf-8", errors="replace")
        return self.graph.record_exchange(
            "http", final_url,
            {
                "method": method, "url": url,
                "headers": self._redacted_headers(request_headers),
                "artifact": request_artifact,
                "body_artifact": request_body_artifact,
                "body_size": len(request_body),
            },
            {
                "status": status, "url": final_url,
                "headers": self._redacted_headers(response_headers),
                "artifact": response_artifact,
                "body_artifact": response_body_artifact,
                "body_size": len(response_body), "elapsed_ms": elapsed_ms,
                "body_preview": text[:4000],
            },
            agent_id=agent_id, task_id=task_id,
        )

    def record_local_exec(
        self, *, target_label: str, argv: list, exit_code: int,
        stdout: bytes, stderr: bytes, request_extra: dict, response_extra: dict,
        elapsed_ms: float, timed_out: bool = False, agent_id: str = "", task_id: str = "",
    ) -> int:
        """Record a sandboxed local CLI execution into the native evidence store.

        Reuses http-request/http-response artifact kinds so replay_request() and
        full_response() work unchanged; full_response()['body'] is exact stdout+stderr.
        """
        label = str(target_label)[:120]
        bundle_bytes = json.dumps(request_extra, sort_keys=True, default=str).encode("utf-8")
        import hashlib as _hashlib
        req_url = f"local-exec://{label}/{_hashlib.sha256(bundle_bytes).hexdigest()[:16]}"
        req_body_id = self.store.put(bundle_bytes or b"{}", "http-request-body", {"task_id": task_id}).id
        request_artifact = self.store.put(json.dumps({
            "method": "LOCAL_EXEC", "url": req_url, "headers": {}, "body_artifact": req_body_id,
            **request_extra,
        }, ensure_ascii=False, default=str), "http-request", {"task_id": task_id}).id

        combined = (stdout or b"") + (b"\n" if stdout and stderr else b"") + (stderr or b"")
        text = combined.decode("utf-8", errors="replace")
        response_body_artifact = self.store.put(combined, "http-response-body", {"task_id": task_id}).id
        response_artifact = self.store.put(json.dumps({
            "status": int(exit_code), "url": req_url,
            "headers": {
                "X-REK-Exit-Code": str(int(exit_code)),
                "X-REK-Timed-Out": str(bool(timed_out)).lower(),
            },
            "body_artifact": response_body_artifact, "elapsed_ms": elapsed_ms,
            **response_extra,
        }, ensure_ascii=False, default=str), "http-response", {"task_id": task_id}).id
        return self.graph.record_exchange(
            "local-exec", req_url,
            {
                "method": "LOCAL_EXEC", "url": req_url, "headers": {},
                "artifact": request_artifact, "body_artifact": req_body_id,
                "body_size": len(bundle_bytes), "argv": list(argv)[:80],
            },
            {
                "status": int(exit_code), "url": req_url,
                "headers": {"X-REK-Exit-Code": str(int(exit_code))},
                "artifact": response_artifact, "body_artifact": response_body_artifact,
                "body_size": len(combined), "elapsed_ms": elapsed_ms,
                "body_preview": text[:4000], "timed_out": bool(timed_out),
            },
            agent_id=agent_id, task_id=task_id,
        )

    def replay_request(self, exchange_id: int) -> dict:
        exchange = self.graph.get_exchange(exchange_id)
        if not exchange:
            raise ArtifactError("unknown exchange")
        request = exchange["request"]
        artifact = request.get("artifact")
        if not artifact:
            raise ArtifactError("exchange has no full-fidelity request")
        value = json.loads(self.store.get_text(artifact, "http-request"))
        body_id = value.get("body_artifact")
        value["body"] = self.store.get(body_id, "http-request-body") if body_id else b""
        return value

    def response_body(self, exchange_id: int) -> bytes:
        exchange = self.graph.get_exchange(exchange_id)
        if not exchange:
            raise ArtifactError("unknown exchange")
        body_id = exchange["response"].get("body_artifact")
        return self.store.get(body_id, "http-response-body") if body_id else b""

    def full_response(self, exchange_id: int) -> dict:
        exchange = self.graph.get_exchange(exchange_id)
        if not exchange:
            raise ArtifactError("unknown exchange")
        artifact = exchange["response"].get("artifact")
        if not artifact:
            raise ArtifactError("exchange has no full-fidelity response")
        value = json.loads(self.store.get_text(artifact, "http-response"))
        value["body"] = self.response_body(exchange_id)
        return value
