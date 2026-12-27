"""Local binary / CLI target execution, evidence recording and deterministic oracles.

Built for non-HTTP targets (e.g., Bootgen image generation & authentication) where
integrity/authenticity proofs come from CLI exit codes, stdout/stderr and binary
output bytes — not HTTP responses.

Every run executes inside macOS Seatbelt with kernel-level network denial
(`(deny network*)`) and writes restricted to a fresh sandbox directory. All steps
and input/output files are captured in REK's ArtifactStore + exchanges table so
verbatim evidence review and independent CandidateValidator replay work identically
to HTTP findings.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import time
import uuid
from pathlib import Path
from typing import Optional

SAFE_RELPATH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]{0,200}$")
MAX_INPUT_BYTES = 32 * 1024 * 1024
MAX_TOTAL_INPUT_BYTES = 96 * 1024 * 1024
MAX_SNAPSHOT_FILE = 8 * 1024 * 1024
MAX_STORE_OUTPUT_FILE = 16 * 1024 * 1024
MAX_STEPS = 60
DEFAULT_PATH = "/usr/bin:/bin:/usr/local/sbin:/usr/local/bin:/opt/homebrew/bin"


def local_seatbelt_profile(workdir: Path, broker_port: Optional[int] = None, allow_docker_socket: bool = False) -> str:
    """Seatbelt profile: blocks ALL network (incl. bind) unless a broker port is supplied.

    When allow_docker_socket=True, allows ONLY outbound connections to local Docker daemon
    Unix domain sockets (for offline container-based targets); TCP/IP stays denied.
    """
    wd_resolved = str(workdir.resolve())
    wd_str = str(workdir)
    home = os.path.expanduser("~")
    lines = [
        "(version 1)",
        "(allow default)",
        "(deny network*)",
    ]
    if broker_port:
        lines.append(f'(allow network-outbound (remote tcp "localhost:{int(broker_port)}"))')
    if allow_docker_socket:
        sock_candidates = {
            "/var/run/docker.sock",
            os.path.realpath("/var/run/docker.sock"),
            f"{home}/.docker/run/docker.sock",
        }
        for sp in sorted(sock_candidates):
            if sp and sp.startswith("/"):
                lines.append(f'(allow network-outbound (remote unix-socket (path-literal "{sp}")))')
    lines.extend([
        f'(deny file-read* (subpath "{home}/.ssh") (subpath "{home}/.aws") (subpath "{home}/.gnupg") '
        f'(subpath "{home}/Library/Keychains") (literal "{home}/.zshrc") (literal "{home}/.bashrc") '
        f'(literal "{home}/.gitconfig"))',
        '(deny file-write* (subpath "/Users") (subpath "/private/var/folders") (subpath "/private/tmp") '
        '(subpath "/tmp") (subpath "/etc") (subpath "/usr") (subpath "/opt"))',
        f'(allow file-write* (subpath "{wd_resolved}") (subpath "{wd_str}") '
        '(subpath "/dev/null") (subpath "/dev/stdout") (subpath "/dev/stderr"))',
    ])
    return "\n".join(lines) + "\n"


def _safe_relpath(rel: str) -> str:
    rel = str(rel or "").strip().replace("\\", "/")
    if not rel or rel.startswith("/") or ".." in rel.split("/") or not SAFE_RELPATH_RE.match(rel):
        raise ValueError(f"unsafe relative path: {rel!r}")
    return rel


def _decode_bytes_spec(spec, store=None) -> bytes:
    if isinstance(spec, bytes):
        return spec
    if isinstance(spec, str):
        return spec.encode("utf-8")
    if isinstance(spec, dict):
        if "artifact_id" in spec and store is not None:
            return store.get(str(spec["artifact_id"]), None)
        if "base64" in spec:
            return base64.b64decode(str(spec["base64"]))
        if "hex" in spec:
            return bytes.fromhex(str(spec["hex"]))
        if "text" in spec:
            return str(spec["text"]).encode("utf-8")
    raise ValueError("value must be string or {text|hex|base64|artifact_id}")


def _write_inputs(workdir: Path, inputs: dict, store=None) -> dict:
    manifest = {}
    total = 0
    root = workdir.resolve()
    for rel, spec in (inputs or {}).items():
        rp = _safe_relpath(rel)
        raw = _decode_bytes_spec(spec, store=store)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError(f"input {rp} exceeds 32 MiB")
        total += len(raw)
        if total > MAX_TOTAL_INPUT_BYTES:
            raise ValueError("total input size exceeds 96 MiB")
        target = (root / rp).resolve()
        if not str(target).startswith(str(root) + os.sep):
            raise ValueError(f"path escapes sandbox: {rp}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        aid = store.put(raw, "http-request-body", {"path": rp}).id if store is not None else None
        manifest[rp] = {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "artifact_id": aid}
    return manifest


def _snapshot_files(workdir: Path, store=None) -> dict:
    snap = {}
    root = workdir.resolve()
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(root).as_posix()
        if rel.startswith(".profile-") and rel.endswith(".sb"):
            continue
        if "__pycache__" in rel or rel.startswith("Library/Caches/") or rel.endswith(".pyc"):
            continue
        try:
            size = p.stat().st_size
            if size <= MAX_SNAPSHOT_FILE:
                data = p.read_bytes()
                hval = hashlib.sha256(data).hexdigest()
            else:
                h = hashlib.sha256()
                with open(p, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                data = None
                hval = h.hexdigest()
        except OSError:
            continue
        entry = {"size": size, "sha256": hval, "_data": data}
        if store is not None and data is not None and size <= MAX_STORE_OUTPUT_FILE:
            try:
                entry["artifact_id"] = store.put(data, "http-response-body", {"path": rel}).id
            except Exception:
                pass
        snap[rel] = entry
    return snap


def _public_snapshot(snap: dict, max_items: int = 120) -> list[dict]:
    items = []
    for rel, meta in list(snap.items())[:max_items]:
        items.append({
            "path": rel, "size": meta["size"],
            "sha256": meta["sha256"][:16], "artifact_id": meta.get("artifact_id"),
        })
    return items


def _serializable_bundle(bundle: dict, input_manifest: dict) -> dict:
    return {
        "label": str(bundle.get("label") or "")[:120],
        "inputs": input_manifest,
        "steps": bundle.get("steps") or [],
        "oracle": bundle.get("oracle") or {},
        "timeout": bundle.get("timeout", 30),
        "network": "none",
        "allow_local_docker_socket": bool(bundle.get("allow_local_docker_socket", False)),
    }


def run_local_bundle(
    bundle: dict, workspace_root: Path, recorder=None, store=None,
    agent_id: str = "local-target", task_id: str = "local-target",
    run_label: Optional[str] = None, canary: Optional[str] = None,
    record_step_indices: Optional[set] = None,
) -> dict:
    """Execute a local bundle in one fresh Seatbelt sandbox and record exec steps as evidence."""
    steps = bundle.get("steps") or []
    if not steps or not isinstance(steps, list):
        raise ValueError("bundle.steps must be a non-empty list")
    if len(steps) > MAX_STEPS:
        raise ValueError(f"bundle.steps limited to {MAX_STEPS}")
    if str(bundle.get("network") or "none") != "none":
        raise ValueError("run_local_bundle enforces network='none' (kernel blocks all sockets)")

    canary = canary or ("rek" + uuid.uuid4().hex[:12])
    label = re.sub(r"[^A-Za-z0-9_-]", "-", (run_label or bundle.get("label") or "run"))[:50]
    base_root = Path(workspace_root).resolve() / "local-runs"
    base_root.mkdir(parents=True, exist_ok=True)
    run_dir = base_root / f"{label}-{uuid.uuid4().hex[:10]}"
    run_dir.mkdir(parents=True, mode=0o700)

    def subst(text: str) -> str:
        return str(text).replace("{{CANARY}}", canary)

    raw_inputs = bundle.get("inputs") or {}
    is_manifest = bool(raw_inputs) and all(
        isinstance(v, dict) and "artifact_id" in v and "sha256" in v for v in raw_inputs.values()
    )
    if is_manifest:
        materialized = {rp: store.get(meta["artifact_id"], None) for rp, meta in raw_inputs.items()}
        input_manifest = _write_inputs(run_dir, materialized, store=store)
    else:
        sub_inputs = {}
        for rp, spec in raw_inputs.items():
            if isinstance(spec, str):
                sub_inputs[rp] = subst(spec)
            elif isinstance(spec, dict) and isinstance(spec.get("text"), str):
                s2 = dict(spec)
                s2["text"] = subst(s2["text"])
                sub_inputs[rp] = s2
            else:
                sub_inputs[rp] = spec
        input_manifest = _write_inputs(run_dir, sub_inputs, store=store)

    prof_path = run_dir / f".profile-{uuid.uuid4().hex[:8]}.sb"
    prof_path.write_text(
        local_seatbelt_profile(run_dir, None, allow_docker_socket=bool(bundle.get("allow_local_docker_socket", False))),
        encoding="utf-8",
    )
    sb_bin = shutil.which("sandbox-exec")
    if not sb_bin:
        raise RuntimeError("sandbox-exec unavailable; refusing unsandboxed local target run")

    env = {
        "PATH": DEFAULT_PATH, "HOME": str(run_dir), "TMPDIR": str(run_dir),
        "LANG": "C", "LC_ALL": "C", "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "REK_CANARY": canary,
    }

    step_results = []
    full_outputs: list[tuple[str, str]] = []
    snapshots: list[dict] = []
    evidence_ids: list[int] = []
    primary_evidence_id = None

    try:
        for idx, step in enumerate(steps):
            timeout = max(1, min(int(step.get("timeout") or bundle.get("timeout") or 30), 180))
            kind = "exec"
            argv, script = None, None
            res = {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False, "duration_s": 0.0, "sanitizer_lines": []}

            if "json_file" in step:
                jf = step["json_file"]
                rp = _safe_relpath(jf["path"])
                def _subst_json(v):
                    if isinstance(v, str):
                        return subst(v)
                    if isinstance(v, list):
                        return [_subst_json(x) for x in v]
                    if isinstance(v, dict):
                        return {k: _subst_json(val) for k, val in v.items()}
                    return v
                data = json.dumps(_subst_json(jf.get("data")), ensure_ascii=False, indent=2).encode("utf-8")
                fp = run_dir / rp
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_bytes(data)
                kind, note = "json_file", f"wrote {len(data)} bytes JSON to {rp}"
            elif "write_file" in step:
                wf = step["write_file"]
                rp = _safe_relpath(wf["path"])
                payload = {k: (subst(v) if isinstance(v, str) else v) for k, v in wf.items() if k != "path"}
                data = _decode_bytes_spec(payload)
                fp = run_dir / rp
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_bytes(data)
                kind, note = "write_file", f"wrote {len(data)} bytes to {rp}"
            elif "append_file" in step:
                af = step["append_file"]
                rp = _safe_relpath(af["path"])
                data = _decode_bytes_spec({k: v for k, v in af.items() if k != "path"})
                with open(run_dir / rp, "ab") as fh:
                    fh.write(data)
                kind, note = "append_file", f"appended {len(data)} bytes to {rp}"
            elif "patch_file" in step:
                pf = step["patch_file"]
                rp = _safe_relpath(pf["path"])
                fp = run_dir / rp
                data = bytearray(fp.read_bytes())
                offset = int(pf.get("offset", 0))
                if offset < 0:
                    raise ValueError("patch_file offset must be >= 0")
                if "hex" in pf:
                    patch = bytes.fromhex(str(pf["hex"]))
                elif "base64" in pf:
                    patch = base64.b64decode(str(pf["base64"]))
                else:
                    patch = bytes([int(pf.get("byte", 0)) & 0xFF]) * int(pf.get("length", 1))
                if offset + len(patch) > len(data):
                    data.extend(b"\x00" * (offset + len(patch) - len(data)))
                data[offset:offset + len(patch)] = patch
                fp.write_bytes(bytes(data))
                kind, note = "patch_file", f"patched {len(patch)} bytes at [{offset}, {offset + len(patch)}) in {rp}"
            elif "copy_file" in step:
                cf = step["copy_file"]
                src, dst = _safe_relpath(cf["src"]), _safe_relpath(cf["dst"])
                shutil.copyfile(run_dir / src, run_dir / dst)
                kind, note = "copy_file", f"copied {src} -> {dst}"
            elif "truncate_file" in step:
                tf = step["truncate_file"]
                rp = _safe_relpath(tf["path"])
                fp = run_dir / rp
                new_size = int(tf["size"])
                fp.write_bytes(fp.read_bytes()[:new_size])
                kind, note = "truncate_file", f"truncated {rp} to {new_size} bytes"
            else:
                kind = "exec"
                if "argv" in step:
                    argv = [subst(x) for x in step["argv"]]
                    if not argv or not all(isinstance(a, str) for a in argv):
                        raise ValueError(f"step {idx} argv must be non-empty strings")
                    if "/" not in argv[0]:
                        resolved = shutil.which(argv[0], path=DEFAULT_PATH)
                        if not resolved:
                            raise ValueError(f"executable not found in sandbox PATH: {argv[0]}")
                        argv = [resolved] + argv[1:]
                    cmd = argv
                    note_cmd = argv
                elif "script" in step:
                    script = subst(step["script"])
                    cmd = ["/bin/sh", "-c", script]
                    note_cmd = cmd
                else:
                    raise ValueError(f"step {idx} has no recognized action")

                t0 = time.monotonic()
                timed_out = False
                sb = shutil.which("sandbox-exec")
                try:
                    proc = subprocess.Popen(
                        [sb, "-f", str(prof_path)] + cmd,
                        cwd=str(run_dir), env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        start_new_session=True,
                    )
                    try:
                        out_b, err_b = proc.communicate(timeout=timeout)
                        rc = proc.returncode
                    except subprocess.TimeoutExpired:
                        timed_out = True
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except OSError:
                            proc.kill()
                        out_b, err_b = proc.communicate(timeout=10)
                        rc = proc.returncode if proc.returncode is not None else -9
                except OSError as exc:
                    out_b, err_b, rc = b"", f"exec error: {exc}".encode("utf-8"), 127
                dur = time.monotonic() - t0
                err_text = err_b.decode("utf-8", "replace")
                san_lines = [ln for ln in err_text.splitlines() if "runtime error:" in ln or "Sanitizer" in ln or "SUMMARY:" in ln]
                res = {
                    "exit_code": rc, "stdout": out_b.decode("utf-8", "replace"),
                    "stderr": err_text, "timed_out": timed_out, "duration_s": round(dur, 3),
                    "sanitizer_lines": san_lines[:8],
                }
                note = f"exit={rc}" + (f" sanitizer={san_lines[0][:120]}" if san_lines else "")
                argv, script = note_cmd, script

            snap = _snapshot_files(run_dir, store=store)
            snapshots.append(snap)
            full_outputs.append((res.get("stdout", ""), res.get("stderr", "")))

            eid = None
            if recorder is not None and kind == "exec" and (record_step_indices is None or idx in record_step_indices):
                target_label = (Path(argv[0]).name if argv else "shell") + f"-step{idx}"
                eid = recorder.record_local_exec(
                    target_label=target_label,
                    argv=list(argv or ["/bin/sh", "-c", (script or "")[:200]]),
                    exit_code=int(res["exit_code"]),
                    stdout=res["stdout"].encode("utf-8", "replace"),
                    stderr=res["stderr"].encode("utf-8", "replace"),
                    request_extra={
                        "local_bundle": _serializable_bundle(bundle, input_manifest),
                        "step_index": idx, "step_kind": kind,
                    },
                    response_extra={
                        "step_index": idx, "duration_s": res["duration_s"],
                        "sanitizer_lines": res.get("sanitizer_lines") or [],
                        "files": _public_snapshot(snap, max_items=60),
                    },
                    elapsed_ms=round(res["duration_s"] * 1000.0, 2),
                    timed_out=res["timed_out"], agent_id=agent_id, task_id=task_id,
                )
                evidence_ids.append(int(eid))
                if primary_evidence_id is None:
                    primary_evidence_id = int(eid)

            step_summary = {
                "index": idx, "kind": kind, "note": note,
                "exit_code": res.get("exit_code"), "timed_out": res.get("timed_out", False),
                "duration_s": res.get("duration_s", 0.0), "evidence_id": eid,
            }
            if res.get("sanitizer_lines"):
                step_summary["sanitizer_lines"] = res["sanitizer_lines"][:4]
            step_summary["stdout_tail"] = (res.get("stdout") or "")[-3000:] if kind == "exec" else ""
            step_summary["stderr_tail"] = (res.get("stderr") or "")[-4000:] if kind == "exec" else ""
            if kind == "exec" and eid is not None:
                combined = res.get("stdout", "") + ("\n" + res.get("stderr", "") if res.get("stderr") else "")
                cand_lines = [ln.strip() for ln in combined.splitlines() if len(ln.strip()) >= 10]
                preferred = [ln for ln in cand_lines if any(k in ln for k in ("FAIL", "MISMATCH", "PROOF_", "MATH_ORACLE", "TAMPER_STILL", "UBSAN", "BG_VERIFY"))]
                step_summary["verbatim_hint"] = (preferred[0] if preferred else (cand_lines[0] if cand_lines else ""))[:280]
            else:
                step_summary["verbatim_hint"] = ""
            step_results.append(step_summary)

        exec_steps = [r for r in step_results if r["kind"] == "exec"]
        last_exec = exec_steps[-1] if exec_steps else None
        last_exec_idx = last_exec["index"] if last_exec else None
        last_exec_eid = last_exec["evidence_id"] if last_exec else primary_evidence_id

        oracle_result = evaluate_local_oracle(bundle.get("oracle") or {}, step_results, snapshots, full_outputs, last_exec_idx)

        # Verbatim excerpt from LAST EXEC step's FULL captured stdout+stderr (guaranteed in recorded body!)
        evidence_excerpt = last_exec.get("verbatim_hint", "") if last_exec is not None else ""

        return {
            "run_dir": str(run_dir),
            "canary": canary,
            "steps": step_results,
            "files": _public_snapshot(snapshots[-1]) if snapshots else [],
            "oracle": oracle_result,
            "evidence_ids": evidence_ids,
            "evidence_id": last_exec_eid or primary_evidence_id,
            "primary_evidence_id": primary_evidence_id,
            "suggested_evidence": evidence_excerpt,
            "sandbox": "seatbelt-network-none+fs-isolated",
        }
    finally:
        try:
            prof_path.unlink(missing_ok=True)
        except OSError:
            pass


def _as_list(val) -> list:
    if val is None:
        return []
    if isinstance(val, (list, tuple)):
        return [str(v) for v in val]
    return [str(val)]


def evaluate_local_oracle(oracle: dict, step_results: list, snapshots: list,
                          full_outputs: Optional[list] = None, last_exec_idx: Optional[int] = None) -> dict:
    """Deterministic oracle evaluation over steps (with full outputs) and per-step file snapshots."""
    checks: list[dict] = []
    oracle = oracle or {}
    if not oracle:
        return {"passed": False, "checks": [], "summary": "No oracle checks specified — fail closed (inconclusive)."}

    exec_steps = [s for s in step_results if s["kind"] == "exec"]
    last_exec = exec_steps[-1] if exec_steps else None
    full_outputs = full_outputs or []

    def _hay(s: dict) -> str:
        i = int(s["index"])
        if 0 <= i < len(full_outputs):
            so, se = full_outputs[i]
            return so + "\n" + se
        return (s.get("stdout_tail", "") + "\n" + s.get("stderr_tail", ""))

    def _get_step(ref) -> Optional[dict]:
        if ref is None or ref == "last":
            return last_exec
        idx = int(ref)
        for s in step_results:
            if s["index"] == idx and s["kind"] == "exec":
                return s
        return None

    if "exit_code" in oracle and last_exec is not None:
        exp = oracle["exit_code"]
        allowed = exp if isinstance(exp, list) else [exp]
        ok = int(last_exec.get("exit_code", -999)) in [int(a) for a in allowed]
        checks.append({"check": "last_step_exit_code", "passed": ok, "detail": f"got {last_exec.get('exit_code')}, expected in {allowed}"})

    for field, neg in (("stdout_contains", False), ("stdout_not_contains", True)):
        if field in oracle and last_exec is not None:
            hay = _hay(last_exec)
            for needle in _as_list(oracle[field]):
                found = needle in hay
                ok = (not found) if neg else found
                checks.append({"check": field, "passed": ok, "detail": f"{needle!r} {'present' if found else 'absent'} (need {'absent' if neg else 'present'})"})

    step_specs = oracle.get("steps") or {}
    if isinstance(step_specs, list):
        step_specs = {str(item.get("index", "last")): item for item in step_specs}
    for ref, spec in step_specs.items():
        s = _get_step(ref)
        if s is None:
            checks.append({"check": f"step[{ref}]", "passed": False, "detail": "exec step not found"})
            continue
        if "exit_code" in spec:
            exp = spec["exit_code"]
            allowed = exp if isinstance(exp, list) else [exp]
            ok = int(s.get("exit_code", -999)) in [int(a) for a in allowed]
            checks.append({"check": f"step[{ref}].exit_code", "passed": ok, "detail": f"got {s.get('exit_code')}, expected in {allowed}"})
        hay = _hay(s)
        for k in ("stdout_contains", "stdout_not_contains", "output_contains", "output_not_contains"):
            for needle in _as_list(spec.get(k)):
                neg = "not_contains" in k
                found = needle in hay
                ok = (not found) if neg else found
                checks.append({"check": f"step[{ref}].{k}", "passed": ok, "detail": f"{needle!r} -> {'ok' if ok else 'MISMATCH'}"})

    final_snap = snapshots[-1] if snapshots else {}
    allow_empty = bool(oracle.get("allow_empty_files", False))
    for rel in oracle.get("file_exists") or []:
        rp = str(rel)
        meta = final_snap.get(rp)
        ok = meta is not None and (allow_empty or meta["size"] > 0)
        checks.append({"check": "file_exists", "passed": ok, "detail": f"{rp}: size={meta['size'] if meta else None}"})

    for spec in oracle.get("file_fields") or []:
        rp = str(spec.get("file") or "")
        snap = final_snap
        if spec.get("step") is not None:
            si = int(spec["step"])
            if -len(snapshots) <= si < len(snapshots):
                snap = snapshots[si]
        meta = snap.get(rp)
        data = (meta or {}).get("_data")
        size, off = int(spec.get("size", 4)), int(spec.get("offset", 0))
        endian = str(spec.get("endian") or "little")
        if data is None or off < 0 or off + size > len(data) or size not in (1, 2, 4, 8):
            checks.append({"check": "file_field", "passed": False, "detail": f"cannot read {rp}@{off} size {size}"})
            continue
        actual = int.from_bytes(data[off:off + size], endian)
        if "equals_ref_offset" in spec:
            ref_meta = snap.get(str(spec["ref_file"]))
            ref_data = (ref_meta or {}).get("_data") or b""
            roff = int(spec["equals_ref_offset"])
            ref_val = int.from_bytes(ref_data[roff:roff + size], endian) if 0 <= roff and roff + size <= len(ref_data) else None
            ok = ref_val is not None and actual == ref_val
            checks.append({"check": f"field:{rp}@{off}", "passed": ok, "detail": f"0x{actual:x} vs ref 0x{ref_val:x}" if ref_val is not None else "ref unreadable"})
        else:
            expected = int(spec["equals"])
            ok = actual == expected
            checks.append({"check": f"field:{rp}@{off}", "passed": ok, "detail": f"got 0x{actual:x} ({actual}), expected 0x{expected:x} ({expected})"})

    for spec in oracle.get("file_diff") or []:
        fa, fb = str(spec.get("file_a")), str(spec.get("file_b") or spec.get("file_a"))
        sa, sb = final_snap, final_snap
        if spec.get("step_a") is not None:
            sa = snapshots[int(spec["step_a"])]
        if spec.get("step_b") is not None:
            sb = snapshots[int(spec["step_b"])]
        ma, mb = sa.get(fa), sb.get(fb)
        da = (ma or {}).get("_data")
        db = (mb or {}).get("_data")
        if da is None or db is None:
            checks.append({"check": "file_diff", "passed": False, "detail": f"unavailable file bytes {fa} / {fb}"})
            continue
        n = min(len(da), len(db))
        diff_positions = [i for i in range(n) if da[i] != db[i]] + list(range(n, max(len(da), len(db))))
        ok = True
        details = [f"total_differing_bytes={len(diff_positions)} sizes={len(da)},{len(db)}"]
        for rng in spec.get("must_differ_ranges") or []:
            s, e = int(rng[0]), int(rng[1])
            cnt = sum(1 for i in diff_positions if s <= i < e)
            if cnt == 0:
                ok = False
            details.append(f"differ_in[{s},{e})={cnt}")
        for rng in spec.get("identical_ranges") or []:
            s, e = int(rng[0]), int(rng[1])
            cnt = sum(1 for i in diff_positions if s <= i < e)
            if cnt != 0:
                ok = False
            details.append(f"differ_in_identical_range[{s},{e})={cnt}")
        if spec.get("min_differing_bytes") is not None:
            req = int(spec["min_differing_bytes"])
            if len(diff_positions) < req:
                ok = False
            details.append(f"min_required={req}")
        if spec.get("max_differing_bytes") is not None:
            req = int(spec["max_differing_bytes"])
            if len(diff_positions) > req:
                ok = False
            details.append(f"max_allowed={req}")
        checks.append({"check": f"file_diff:{fa}", "passed": ok, "detail": "; ".join(details)[:400]})

    # Fail closed on negative-only assertions: require at least one positive anchor check
    # (exit_code, contains, file_exists, file_fields or file_diff) so a crash with empty stdout
    # can never satisfy an oracle.
    positive_checks = [c for c in checks if not (c["check"].endswith("stdout_not_contains") or c["check"].endswith("output_not_contains"))]
    passed = bool(checks) and bool(positive_checks) and all(c["passed"] for c in checks)
    failed_names = [c["check"] for c in checks if not c["passed"]][:5]
    if not positive_checks:
        summary = "Oracle has only negative-only checks (no positive anchor) — fail closed. Add exit_code, stdout_contains, file_fields or file_diff."
    else:
        summary = (
            f"All {len(checks)} oracle checks passed on fresh sandboxed execution."
            if passed else
            f"{sum(1 for c in checks if not c['passed'])}/{len(checks)} oracle checks failed ({', '.join(failed_names)})."
        )
    return {"passed": passed, "checks": checks[:40], "summary": summary}


def replay_local_evidence(recorder, request: dict, workspace_root: Path, original_evidence_id: int) -> dict:
    """Independent validator replay of a recorded local-exec evidence bundle."""
    bundle = request.get("local_bundle")
    if not isinstance(bundle, dict):
        raise ValueError("recorded local-exec request has no local_bundle")
    orig_step = int(request.get("step_index", 0))
    # Fresh random canary -> proves PoC is not a canned output
    fresh_canary = "rekfresh" + uuid.uuid4().hex[:12]
    # Record ONLY the originally cited step index (and the final step if different) to limit noise
    keep = {orig_step}
    out = run_local_bundle(
        bundle, workspace_root, recorder=recorder,
        store=getattr(recorder, "store", None),
        agent_id="independent-local-validator", task_id="candidate-validation",
        run_label="validate", canary=fresh_canary, record_step_indices=keep,
    )
    step_eid = None
    for s in out["steps"]:
        if int(s["index"]) == orig_step:
            step_eid = s.get("evidence_id")
    return {"result": out, "step_evidence_id": step_eid or out.get("evidence_id")}


def register_local_target_tools(reg) -> None:
    from .tools import Tool, ToolError

    def _run_handler(args: dict, ctx) -> str:
        if ctx.research_http is None or getattr(ctx.research_http, "recorder", None) is None:
            raise ToolError("run_local_target requires research_http recorder")
        bundle = {
            "label": str(args.get("label") or "local")[:60],
            "inputs": args.get("inputs") or {},
            "steps": args.get("steps") or [],
            "oracle": args.get("oracle") or {},
            "timeout": args.get("timeout", 30),
            "network": "none",
            "allow_local_docker_socket": bool(args.get("allow_local_docker_socket", False)),
        }
        if args.get("script") and not bundle["steps"]:
            bundle["steps"] = [{"script": args["script"], "timeout": args.get("timeout", 30)}]
        if args.get("argv") and not bundle["steps"]:
            bundle["steps"] = [{"argv": args["argv"], "timeout": args.get("timeout", 30)}]
        store = getattr(ctx.research_http.recorder, "store", None)
        try:
            out = run_local_bundle(
                bundle, Path(ctx.workdir), recorder=ctx.research_http.recorder, store=store,
                agent_id=ctx.agent_id or "local-target", task_id=ctx.task_id or "local-target",
            )
        except ValueError as exc:
            raise ToolError(str(exc))
        ctx.graph.log_event("local_target_run", {
            "label": bundle["label"], "run_dir": out["run_dir"],
            "oracle_passed": out["oracle"]["passed"],
            "evidence_id": out["evidence_id"], "steps": len(out["steps"]),
        }, agent_id=ctx.agent_id, task_id=ctx.task_id)
        compact_steps = []
        for s in out["steps"][:40]:
            cs = dict(s)
            cs["stdout_tail"] = s.get("stdout_tail", "")[-2200:]
            cs["stderr_tail"] = s.get("stderr_tail", "")[-2600:]
            compact_steps.append(cs)
        resp = {
            "run_dir": out["run_dir"],
            "steps": compact_steps,
            "files": out["files"][:50],
            "oracle": out["oracle"],
            "oracle_specified": bool(bundle.get("oracle")),
            "evidence_ids": out["evidence_ids"],
            "evidence_id": out["evidence_id"],
            "suggested_evidence": out["suggested_evidence"],
            "hint": (
                "If oracle.passed is True and it proves in-scope integrity/authenticity impact: call record_finding with "
                "evidence=<verbatim string from that step's stdout/stderr (use suggested_evidence or exact substring from stdout_tail/stderr_tail of the cited evidence_id step)>, "
                "evidence_id=<evidence_id of THAT step from steps[i].evidence_id>, root_cause='local-integrity-authenticity-proof', "
                "severity='high'|'medium', detail={measured_impact, proof_basis:'executed-live', threat_model_fit:'...', counterevidence:'control result', poc_summary:'...'} "
                "(bundle + oracle are stored in the evidence record; independent CandidateValidator re-executes and verifies automatically). "
                "If oracle.passed is False, do NOT report a finding — refine or record falsified constraint via record_fact."
            ),
        }
        return json.dumps(resp, ensure_ascii=False, indent=2)[:36_000]

    def _inspect_handler(args: dict, ctx) -> str:
        run_dir = Path(str(args.get("run_dir") or "")).resolve()
        if not run_dir.is_dir() or run_dir.name not in {p.name for p in run_dir.parent.glob("*")} or "local-runs" not in run_dir.parts:
            raise ToolError("run_dir must be a run_local_target directory under local-runs")
        rel_path = str(args.get("file") or "").strip().lstrip("/")
        if ".." in rel_path.split("/") or not rel_path:
            raise ToolError("invalid file")
        fp = (run_dir / rel_path).resolve()
        if not str(fp).startswith(str(run_dir) + os.sep) or not fp.is_file():
            raise ToolError("file not found inside run_dir")
        data = fp.read_bytes()
        offset = max(0, int(args.get("offset") or 0))
        length = max(1, min(int(args.get("length") or 128), 4096))
        chunk = data[offset:offset + length]
        out = {
            "file": rel_path, "size": len(data), "offset": offset,
            "hex": chunk.hex(), "sha256": hashlib.sha256(data).hexdigest(),
        }
        if len(chunk) >= 4:
            out["u32_le"] = [int.from_bytes(chunk[i:i + 4], "little") for i in range(0, len(chunk) - 3, 4)][:24]
            out["u32_be"] = [int.from_bytes(chunk[i:i + 4], "big") for i in range(0, len(chunk) - 3, 4)][:24]
        other = args.get("compare_file")
        if other:
            ofp = (run_dir / str(other)).resolve()
            if not str(ofp).startswith(str(run_dir) + os.sep) or not ofp.is_file():
                raise ToolError("compare_file not found inside run_dir")
            ob = ofp.read_bytes()
            diffs = [i for i in range(min(len(data), len(ob))) if data[i] != ob[i]] + list(range(min(len(data), len(ob)), max(len(data), len(ob))))
            ranges = []
            for pos in diffs[:50_000]:
                if ranges and pos == ranges[-1][1]:
                    ranges[-1][1] += 1
                else:
                    ranges.append([pos, pos + 1])
            out["diff"] = {
                "total_differing_bytes": len(diffs), "ranges_first40": ranges[:40],
                "ranges_total_count": len(ranges),
            }
        return json.dumps(out, indent=2)[:20_000]

    reg.register(Tool(
        name="run_local_target",
        description=(
            "Run local CLI/binary commands (like bootgen, openssl, python3, shasum) inside macOS Seatbelt with ALL network "
            "sockets denied at kernel level and file writes isolated to a fresh sandbox dir. Supports multiple ordered steps "
            "(argv list, script via /bin/sh -c, write_file, patch_file at offset with hex, truncate_file, copy_file, append_file), "
            "input file materialization (text, hex, base64; {{CANARY}} placeholder substituted with fresh random canary each run), "
            "deterministic integrity/authenticity oracle checks, and records every exec step into REK evidence store "
            "(returns per-step evidence_id + suggested_evidence). "
            "Oracle keys: exit_code (int or list, last exec step), stdout_contains / stdout_not_contains (str or list, checked against "
            "stdout+stderr of last exec step), steps ({'0': {exit_code, stdout_contains,...}, 'last': {...}}), file_exists ([paths]), "
            "file_fields ([{file, offset, size:1|2|4|8, endian:'little'|'big', equals:int, step?:idx}]), file_diff ([{file_a, file_b, "
            "step_a?:idx, step_b?:idx, must_differ_ranges:[[s,e]], identical_ranges:[[s,e]], min_differing_bytes, max_differing_bytes}]). "
            "Prefer {'json_file': {'path':'spec.json', 'data': { ...JSON object... }}} over write_file to create JSON config files "
            "(REK serializes the object cleanly — no manual JSON string escaping needed!). "
            "If you omit bundle.oracle, oracle.passed is False by fail-closed design (see oracle_specified=False) — judge test results "
            "from step stdout_tail in that case, and only supply a positive-anchor bundle.oracle when testing a specific expected property or PoC. "
            "step index in steps[] oracle and file_diff refers to the 'index' field of each step in returned steps[]. "
            "Example step dicts: {'argv':['/path/to/bootgen','-arch','zynqmp','-image','in.bif','-o','out.bin','-w','on']}, "
            "{'copy_file':{'src':'out.bin','dst':'tampered.bin'}}, {'patch_file':{'path':'tampered.bin','offset':128,'hex':'ff'}}, "
            "{'script':'/path/to/bootgen -read ... -verify ...'}."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "label": {"type": "string"}, "script": {"type": "string"}, "argv": {"type": "array"},
                "inputs": {"type": "object"}, "steps": {"type": "array"}, "oracle": {"type": "object"},
                "timeout": {"type": "integer", "default": 30},
            },
        },
        handler=_run_handler, active=True, autonomous=True, source="local-target", scope_freeform=False,
        target_extractor=lambda a: [],
    ))

    def _cli_test_handler(args: dict, ctx) -> str:
        if ctx.research_http is None or getattr(ctx.research_http, "recorder", None) is None:
            raise ToolError("run_cli_test requires research_http recorder")
        script = args.get("script") or ""
        if not isinstance(script, str) or not script.strip() or len(script.encode("utf-8")) > 60_000:
            raise ToolError("script must be a non-empty shell/Python script string under 60 KiB")
        expect_output = args.get("expect_output") or []
        if isinstance(expect_output, str):
            expect_output = [expect_output]
        expect_exit = args.get("expect_exit", 0)
        oracle = {}
        if expect_exit is not None and expect_exit != "":
            oracle["exit_code"] = expect_exit if isinstance(expect_exit, list) else int(expect_exit)
        if expect_output:
            oracle["stdout_contains"] = [str(s) for s in expect_output][:30]
        if args.get("files_expected"):
            oracle["file_exists"] = [str(f) for f in args["files_expected"]][:20]
        timeout = max(5, min(int(args.get("timeout", 60)), 120))
        bundle = {
            "label": str(args.get("label") or "cli-test")[:60],
            "inputs": args.get("inputs") or {},
            "steps": [{"script": script, "timeout": timeout}],
            "oracle": oracle,
            "timeout": timeout,
            "network": "none",
        }
        store = getattr(ctx.research_http.recorder, "store", None)
        try:
            out = run_local_bundle(
                bundle, Path(ctx.workdir), recorder=ctx.research_http.recorder, store=store,
                agent_id=ctx.agent_id or "cli-test", task_id=ctx.task_id or "cli-test",
            )
        except ValueError as exc:
            raise ToolError(str(exc))
        st = out["steps"][-1] if out["steps"] else {}
        resp = {
            "passed": bool(out["oracle"]["passed"]),
            "exit_code": st.get("exit_code"),
            "stdout": st.get("stdout_tail", "")[-6000:],
            "stderr": st.get("stderr_tail", "")[-6000:],
            "evidence_id": st.get("evidence_id"),
            "verbatim_hint": st.get("verbatim_hint", ""),
            "oracle_summary": out["oracle"]["summary"],
            "run_dir": out["run_dir"],
            "note": (
                "If `passed` is True and this script's `expect_output`/`expect_exit` markers prove a real security integrity/authenticity violation "
                "(not a crash, not expected unauthenticated behavior, and baseline control is clean): call record_finding with "
                "root_cause='local-integrity-authenticity-proof', evidence_id=<evidence_id above>, evidence=<exact verbatim line from `stdout` above>, "
                "title, severity, detail={measured_impact, proof_basis:'executed-live', threat_model_fit, counterevidence}. "
                "REK replays this exact script in a fresh sandbox with fresh canary and verifies oracle again."
            ),
        }
        return json.dumps(resp, ensure_ascii=False, indent=2)[:24_000]

    reg.register(Tool(
        name="run_cli_test",
        description=(
            "Run ONE self-contained shell/Python script locally in a macOS Seatbelt sandbox with ALL network sockets disabled by the kernel "
            "and writes isolated to a fresh sandbox directory. SIMPLE FLAT PARAMETERS — ideal for PoC scripts: pass `script` (use `python3 - <<'PY'\\n...\\nPY` "
            "heredoc for Python tests), optional `inputs` ({filename: text_or_{hex|base64|text}} created in sandbox cwd before running), "
            "`expect_exit` (expected script exit code, default 0), `expect_output` (list of exact substrings that must appear in script stdout/stderr — "
            "set these to markers your script prints ONLY when the hypothesized security violation holds, with positive anchors!), `files_expected` "
            "(optional list of output files that must exist). Returns `passed` (oracle passed), stdout/stderr, `evidence_id` and `verbatim_hint`. "
            "Everything your script needs must be inside `script` or `inputs` (self-contained — sandbox cwd is fresh each call, except absolute paths outside cwd like the bootgen binary are readable)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "script": {"type": "string"}, "label": {"type": "string"},
                "inputs": {"type": "object"}, "expect_exit": {"type": ["integer", "null"], "default": 0},
                "expect_output": {"type": "array"}, "files_expected": {"type": "array"},
                "timeout": {"type": "integer", "default": 60},
            },
            "required": ["script"],
        },
        handler=_cli_test_handler, active=True, autonomous=True, source="local-target", scope_freeform=False,
        target_extractor=lambda a: [],
    ))

    reg.register(Tool(
        name="inspect_binary",
        description="Inspect bytes (hex), u32 LE/BE words, sha256 and byte-diff ranges of files inside a previous run_local_target run_dir.",
        input_schema={
            "type": "object",
            "properties": {
                "run_dir": {"type": "string"}, "file": {"type": "string"},
                "offset": {"type": "integer"}, "length": {"type": "integer"},
                "compare_file": {"type": "string"},
            },
            "required": ["run_dir", "file"],
        },
        handler=_inspect_handler, active=False, autonomous=True, source="local-target", scope_freeform=False,
    ))
