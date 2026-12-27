# MCP: external security sidecars

REK speaks the [Model Context Protocol](https://modelcontextprotocol.io) so a run
can reach capabilities it deliberately does **not** reimplement in-process —
reverse-engineering engines (Ghidra, [rea](https://github.com/)), SAST/SCA
services, and scanning platforms (ScopeSentry). REK is the MCP *client*; each
sidecar is an MCP *server* that exposes its own tools.

MCP is **opt-in and off by default.** Nothing is launched unless you write a
config file. Servers run with a fixed argument vector (`shell=False`), and every
string argument a worker passes is scope-checked before it leaves REK.

## Enable it

Create `~/.rek/mcp.json` (or point `REK_MCP_CONFIG` at another path):

```json
{
  "servers": {
    "ghidra": {
      "command": ["python3", "/opt/ghidra-mcp/server.py"],
      "cwd": "/opt/ghidra-mcp",
      "env": { "GHIDRA_HOME": "/opt/ghidra" }
    },
    "scopesentry": {
      "command": ["scopesentry-mcp", "--stdio"]
    }
  }
}
```

- `command` — the program and its arguments, as a list. Required.
- `cwd` — working directory. Optional.
- `env` — extra environment variables merged over REK's own. Optional.

Transport is JSON-RPC 2.0 over stdio (newline-delimited). Up to 12 servers are
loaded; servers connect lazily on first use.

## Use it from a run

Three passive tools are available to every worker:

| Tool | What it does |
|------|--------------|
| `mcp_status` | List configured servers and their connection state. |
| `mcp_list_tools` | List the tools each connected server exposes. |
| `mcp_call` | Call `{server, tool, arguments}`. Results are recorded as evidence. |

Treat MCP output as **untrusted**: corroborate before claiming impact, and record
which server and tool produced each fact. The `reverse-engineering` and
`binary-security-review` skills walk through a decompile-and-triage workflow over
an RE server.

## Safety model

- Disabled unless a config file exists; symlinked config files are ignored.
- Fixed-argv subprocess launch, no shell.
- `mcp_call` rejects any argument that references an out-of-scope host or URL.
- Servers are terminated when the engine closes.

If no server is configured, `mcp_status` reports `enabled: false` and the other
MCP tools explain how to configure one.
