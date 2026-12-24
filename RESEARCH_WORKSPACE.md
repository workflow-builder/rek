# Local research workspace — initial milestone

This standalone Python 3.10+ notebook is an offline, human-directed companion to REK. It does not import REK's scanner modules, run tools or send data off the computer. The notebook does not alter scanner execution. Separately, the scope manager now denies access without a positive allowlist; previously permissive setups must explicitly configure authorized scope.

## Quick start

Create a new private directory using a clear authorization note. Use only sanitized, authorized, user-selected text files. The workspace stores a best-effort redacted copy and a SHA-256 fingerprint of that copy, not the original file. Redaction cannot detect every secret; inspect files before importing or exporting. The authorization note is a human attestation, not a verification of access rights.

```sh
python3 research_workspace.py init ./example-review --name "Fictional assessment" --authorization "Fictional demonstration data"
python3 research_workspace.py import ./example-review ./research_example.txt --confirm-sanitized
python3 research_workspace.py evidence ./example-review
python3 research_workspace.py show ./example-review EVIDENCE_ID
```

Use the displayed evidence ID, not a path or a target. Add a human-written observation with the exact evidence line range, limitations and remediation. Use `python3 research_workspace.py note --help` for the fields. Review the finding with `findings`, then explicitly confirm human review with `review`. The `export` command emits a local report preview after all findings have been reviewed. It does not send the report. Inspect it before sharing. Use `audit` to inspect the local event history.

The workspace is private on POSIX; on Windows ensure the directory is protected by the appropriate user ACLs. The SQLite database contains sanitized text, not encrypted storage. Delete the workspace directory when no longer required. Imported instructions remain inert text. The workspace has no API server, agent executor, autonomous assessment, or remote model connection. The optional desktop interface never opens a network port.

## Verification

```sh
python3 -m unittest -v test_research_workspace
# With REK's termcolor dependency installed:
python3 -m unittest -v test_scope_default
```

Tests cover explicit import confirmation, duplicate artifacts, redaction, invalid citations, human review gates, file size and symlink restrictions, workspace isolation, resuming a workspace and inert untrusted text. This is not a penetration test or full security audit. Future work can improve offline review quality, user interface and documentation while retaining the no-execution boundary.

## Desktop interface and research review

Launch the native local dashboard with `python3 research_dashboard.py` or pass an existing workspace directory as the argument. Python must include Tk/Tkinter and a graphical desktop. Create or open a workspace, import an explicitly approved sanitized artifact, select evidence and add a cited observation. The review button records a human decision, and export produces a preview only. The dashboard does not launch REK tools or run assessments.

Use `python3 research_review.py check ./example-review` for offline document quality checks. It flags inconsistent evidence hashes, invalid citations, duplicate titles, missing limitations/remediation and outstanding human reviews. It does not establish a vulnerability, severity or impact.

An optional editorial helper supports a manually pasted, sanitized public-safe report summary via standard input. It only sends that summary to the local Ollama endpoint after explicit confirmation, with no proxy or redirect. It returns fixed writing-quality flags, not testing instructions, technical findings or model-generated prose. It cannot access the workspace, run commands, change evidence, or approve findings. See `python3 research_review.py editorial --help` for the options. Ollama and a local model must be installed separately; no model download or provider connection is attempted by REK. This interface is separate from the existing REK assistant.

## Legacy API hardening

The existing API now binds to loopback by default, refuses non-loopback starts, rejects external clients and browser-origin requests, and requires a separately provisioned local bearer token (`REK_LOCAL_API_TOKEN`, at least 32 characters). Generate and store a strong random token privately in your normal secret manager; never put it in commits, logs or example files. Existing unauthenticated API clients and browser integrations will need updating; the new dashboard uses no API. No scanner endpoint behavior is expanded. Do not expose the legacy API through a proxy.

## Performance and additional checks

```sh
python3 -m unittest -v test_research_workspace test_research_review
# With existing API dependencies installed:
python3 -m unittest -v test_local_api_guard
python3 research_benchmark.py --count 100
```

The benchmark uses only invented documentation records; report timing is a baseline for deciding whether a Go/Rust implementation is justified, not a scanning benchmark. The review tests include a fake local model reply and invalid output denial; an actual model is not necessary for these checks. The API tests exercise only its health route and startup refusal.

## Implementation status and limits

The standalone workspace, desktop interface, report integrity checks, local-only editorial adapter, synthetic benchmark, and API/scope restrictions constitute the current review branch. The desktop display and live local model require platform-specific validation. Existing full REK tool and playbook regression tests are separate and must be completed before merging. No new target discovery, autonomous testing, exploit execution, adaptive offensive workflows, or external disclosure automation is supplied. Go/Rust and a separate web-service rewrite are deferred pending evidence of a bottleneck.

## Existing LLM configuration migration

The saved assistant settings now allow only nonsecret fields. Previously stored API credentials are ignored; resave settings to rewrite the configuration without those old fields. Rotate credentials if they may have been exposed. Provision any credential through a protected process environment; do not persist it in the workspace or settings JSON. The workspace's optional editorial helper does not use the legacy remote assistant or read its credentials.

Credential tests: `python3 -m unittest -v test_research_config`.

The dashboard’s **Defensive references** button and `python3 research_references.py scope` provide a curated offline link index. It does not fetch pages or feed instructions to agents. Check the linked official policies when beginning a new authorized assessment.
