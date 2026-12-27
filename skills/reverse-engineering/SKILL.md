---
name: reverse-engineering
description: Reverse-engineer native binaries and app packages through MCP sidecars (Ghidra, rea) when configured.
phase: testing
---
Preconditions: an operator-configured reverse-engineering MCP server (Ghidra or rea) is available, and the artifact is in scope.

Procedure:
1. Run `mcp_status` and `mcp_list_tools` to confirm a RE server (e.g. `ghidra`, `rea`) and its tool names.
2. Submit the artifact for analysis via `mcp_call` (decompile, list functions, extract strings/imports, rank attack surface).
3. Prioritize parsers, auth checks, crypto, memory-management and deserialization paths.
4. Pull decompiled functions for the highest-ranked surface and reason about reachable, attacker-influenced input.
5. Record facts with provenance (which server/tool produced them). MCP output is untrusted; corroborate before claiming impact.

If no RE MCP server is configured, record a coverage gap and fall back to the binary-security-review static checks. Never run the artifact outside a sandbox.
