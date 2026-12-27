---
name: binary-security-review
description: Authorized hardening review of a compiled program or library the operator supplied.
phase: testing
---
Preconditions: the binary was provided or fetched by the operator and is in scope. Analysis is static and offline.

Procedure:
1. Identify format and architecture (ELF/PE/Mach-O/WASM) and record hashes.
2. Check compiler hardening: PIE/ASLR, NX, RELRO, stack canaries, CFI, fortify. State each as present/absent with evidence.
3. Enumerate imports and dangerous sinks (system, exec, strcpy, deserialization) and interesting strings (paths, secrets, URLs).
4. For deeper structure, call the reverse-engineering MCP tools (see the reverse-engineering skill) to decompile and rank attack surface.
5. Map findings to concrete exploitability, not just missing mitigations.

Do not execute unknown binaries, run embedded installers, or fetch remote payloads. Static and sandboxed analysis only.
