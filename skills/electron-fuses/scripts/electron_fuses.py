#!/usr/bin/env python3
"""Offline, read-only Electron fuse + ASAR integrity decoder.

Electron bakes a "fuse wire" into the packaged binary: a run of sentinel bytes
followed by one state byte per fuse (0 = removed/off, 1 = enabled/on, 2 = left
at the build default). This tool locates that wire and reports each fuse's state
and its security implication. It also looks for the ASAR integrity marker. It
reads the file only; it never runs the application.

Usage:
    python3 electron_fuses.py <path-to-electron-binary> [--json]
"""
from __future__ import annotations

import argparse
import json
import sys

SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"

# Fuse order as of Electron's FuseV1 schedule. Index -> (name, dangerous_when).
FUSES = [
    ("RunAsNode", "enabled"),
    ("EnableCookieEncryption", "disabled"),
    ("EnableNodeOptionsEnvironmentVariable", "enabled"),
    ("EnableNodeCliInspectArguments", "enabled"),
    ("EnableEmbeddedAsarIntegrityValidation", "disabled"),
    ("OnlyLoadAppFromAsar", "disabled"),
    ("LoadBrowserProcessSpecificV8Snapshot", "enabled"),
    ("GrantFileProtocolExtraPrivileges", "enabled"),
]
STATE = {0x30: "removed/off", 0x31: "enabled/on", 0x32: "build-default", 0x00: "off", 0x01: "on", 0x02: "default"}


def decode(data: bytes) -> dict:
    index = data.find(SENTINEL)
    if index < 0:
        return {"fuse_wire_found": False, "note": "No Electron fuse sentinel found; not a fused Electron binary or packed/compressed."}
    start = index + len(SENTINEL)
    # First byte after the sentinel is the schema version; fuse states follow.
    version = data[start] if start < len(data) else None
    raw = data[start + 1:start + 1 + len(FUSES)]
    fuses = []
    risks = []
    for i, (name, danger) in enumerate(FUSES):
        byte = raw[i] if i < len(raw) else None
        state = STATE.get(byte, f"unknown(0x{byte:02x})" if byte is not None else "absent")
        on = state in ("enabled/on", "on")
        off = state in ("removed/off", "off")
        risky = (danger == "enabled" and on) or (danger == "disabled" and off)
        if risky:
            risks.append(name)
        fuses.append({"name": name, "state": state, "dangerous_when": danger, "risky": risky})
    return {
        "fuse_wire_found": True,
        "schema_version": version,
        "fuses": fuses,
        "risky_fuses": risks,
        "asar_integrity_marker": b"ElectronAsarIntegrity" in data,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Decode Electron fuses (read-only).")
    parser.add_argument("binary", help="path to the Electron binary (operator-supplied, in scope)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        with open(args.binary, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        print(f"error: cannot read {args.binary}: {exc}", file=sys.stderr)
        return 2
    report = decode(data)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if not report["fuse_wire_found"]:
            print(report["note"])
            return 0
        print(f"schema version: {report['schema_version']}")
        for fuse in report["fuses"]:
            flag = "  RISK" if fuse["risky"] else ""
            print(f"  {fuse['name']:<42} {fuse['state']}{flag}")
        print(f"ASAR integrity marker present: {report['asar_integrity_marker']}")
        if report["risky_fuses"]:
            print("risky fuses: " + ", ".join(report["risky_fuses"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
