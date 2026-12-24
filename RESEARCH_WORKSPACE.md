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

The workspace is private on POSIX; on Windows ensure the directory is protected by the appropriate user ACLs. The SQLite database contains sanitized text, not encrypted storage. Delete the workspace directory when no longer required. Imported instructions remain inert text. No API, agent executor, autonomous assessment, remote model, or UI service is introduced by this milestone.

## Verification

```sh
python3 -m unittest -v test_research_workspace
# With REK's termcolor dependency installed:
python3 -m unittest -v test_scope_default
```

Tests cover explicit import confirmation, duplicate artifacts, redaction, invalid citations, human review gates, file size and symlink restrictions, workspace isolation, resuming a workspace and inert untrusted text. This is not a penetration test or full security audit. Future work can improve offline review quality, user interface and documentation while retaining the no-execution boundary.
