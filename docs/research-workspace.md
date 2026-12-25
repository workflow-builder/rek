# Local research workspace — initial milestone

This standalone Python 3.10+ notebook is an offline, human-directed companion to REK. It does not import REK's scanner modules, run tools or send data off the computer. The notebook does not alter scanner execution. Separately, the scope manager now denies access without a positive allowlist; previously permissive setups must explicitly configure authorized scope.

## Quick start

Create a new private directory using a clear authorization note. Use only sanitized, authorized, user-selected text files. The workspace stores a best-effort redacted copy and a SHA-256 fingerprint of that copy, not the original file. Redaction cannot detect every secret; inspect files before importing or exporting. The authorization note is a human attestation, not a verification of access rights.

```sh
python3 notebook/research_workspace.py init ./example-review --name "Fictional assessment" --authorization "Fictional demonstration data"
python3 notebook/research_workspace.py import ./example-review ./notebook/research_example.txt --confirm-sanitized
python3 notebook/research_workspace.py evidence ./example-review
python3 notebook/research_workspace.py show ./example-review EVIDENCE_ID
```

Use the displayed evidence ID, not a path or a target. Add a human-written observation with the exact evidence line range, limitations and remediation. Use `python3 notebook/research_workspace.py note --help` for the fields. Review the finding with `findings`, then explicitly confirm human review with `review`. The `export` command emits a local report preview after all findings have been reviewed. It does not send the report. Inspect it before sharing. Use `audit` to inspect the local event history.

The workspace is private on POSIX; on Windows ensure the directory is protected by the appropriate user ACLs. The SQLite database contains sanitized text, not encrypted storage. Delete the workspace directory when no longer required. Imported instructions remain inert text. The workspace has no API server, agent executor, autonomous assessment, or remote model connection. The optional desktop interface never opens a network port.

## Verification

```sh
python3 -m unittest -v tests.test_research_workspace
# With REK's termcolor dependency installed:
python3 -m unittest -v tests.test_scope_default
```

Tests cover explicit import confirmation, duplicate artifacts, redaction, invalid citations, human review gates, file size and symlink restrictions, workspace isolation, resuming a workspace and inert untrusted text. This is not a penetration test or full security audit. Future work can improve offline review quality, user interface and documentation while retaining the no-execution boundary.

## Desktop interface and research review

Launch the native local dashboard with `python3 notebook/research_dashboard.py` or pass an existing workspace directory as the argument. Python must include Tk/Tkinter and a graphical desktop. Create or open a workspace, import an explicitly approved sanitized artifact, select evidence and add a cited observation. The review button records a human decision, and export produces a preview only. The dashboard does not launch REK tools or run assessments.

Use `python3 notebook/research_review.py check ./example-review` for offline document quality checks. It flags inconsistent evidence hashes, invalid citations, duplicate titles, missing limitations/remediation and outstanding human reviews. It does not establish a vulnerability, severity or impact.

An optional editorial helper supports a manually pasted, sanitized public-safe report summary via standard input. It only sends that summary to the local Ollama endpoint after explicit confirmation, with no proxy or redirect. It returns fixed writing-quality flags, not testing instructions, technical findings or model-generated prose. It cannot access the workspace, run commands, change evidence, or approve findings. See `python3 notebook/research_review.py editorial --help` for the options. Ollama and a local model must be installed separately; no model download or provider connection is attempted by REK. This interface is separate from the existing REK assistant.

## Session monitor

Choose **Live map** in the desktop dashboard, or start both with `python3 notebook/research_dashboard.py --live`. You can also launch it independently from the checkout with the following command. It uses the Python standard library.

```sh
python3 notebook/research_sessions.py --live
```

The browser opens a read-only page on `127.0.0.1` with a private, per-launch URL. Keep that URL private. The page polls once a second while visible. Closing the desktop window that launched the map or pressing Ctrl+C in the terminal stops the listener. A restart creates a new URL. Use `--no-browser` to print the URL without opening a tab.

- Open or create notebooks in the updated desktop app, or use `notebook/research_workspace.py` under the same user account. Reopen any windows started before this update. The live map starts empty if nothing is registered. No snapshot, import or directory search is required.
- Each **Open** notebook has a row. Select it to see its individual desktop windows, current views, file numbers and latest saved activity. Multiple windows on one notebook share counts. Windows send a heartbeat every three seconds and expire after 15 seconds without one. A view describes what is on screen. The event stream shows saved actions.
- **Recent** shows the last successful CLI command for five minutes. To keep a particular notebook visible even when closed, optionally run `python3 notebook/research_sessions.py --live notebook-a notebook-b`. These **Pinned** notebooks also update when their contents change.
- **Linked sessions** shows other notebooks containing matching sanitized files. For instance, if two windows show F001, their files have identical sanitized contents. Select a linked row to inspect the other notebook. Choose **Shared only** to isolate common files. The scope control on **Event stream** switches both lower panels between all sessions and the selected one. Pause freezes the browser view.
- The desktop app and workspace CLI keep a private local registry at `~/.rek-notebooks/presence.sqlite`. It records notebook paths, random window IDs, task labels, selected evidence IDs and timestamps. Expired rows are removed on the next registry access. Set `REK_SESSION_HOME` to a private directory for a separate group of notebooks, using the same setting in the app and monitor. Set it to `off` to disable registration and live mode. The listener only starts when you request the live map.

### Offline demo and snapshots

Open [the interactive map](../notebook/session_map/index.html) directly from the checkout for a three-minute fictional replay. Demo and snapshot pages work offline without a listener.

![Session monitor with six fictional notebooks](../notebook/session_map/preview.png)

- In the desktop dashboard, open a notebook and choose **Save map**. Add other notebooks when prompted, save a new private HTML file and open it locally. This standalone snapshot needs no companion files.
- For a snapshot from the terminal, run the first example below. For automatic updates, use the second example in a separate terminal. Substitute your existing private notebook directories and a new output path outside your repository.

```sh
python3 notebook/research_sessions.py notebook-a notebook-b --output session-map.html
python3 notebook/research_sessions.py notebook-a notebook-b --output sessions.json --watch 3
```

For the second example, open the local map and choose **Open data** to select `sessions.json`. A browser exposing the local file picker API checks the selected file every two seconds. If you see **Snapshot**, reopen the file to see changes. **Watching file** follows updates while the page is visible. The UTC clock shows the timestamp of the latest snapshot. Stop the terminal reader with Ctrl+C. Refreshing the page opens the original demo or embedded snapshot again.

### Read the map

- In snapshot and demo modes, a session represents a selected notebook. The latest recorded action comes from its audit history. **Active** means activity in the five minutes before the snapshot. **Waiting** means older activity with drafts remaining. **Reviewed** means every file has reviewed observations and no drafts. Other inactive sessions are **Idle**. These labels do not indicate running processes.
- The file count includes each notebook's copy. Unique and shared counts use matching sanitized contents, including matches across differently named files. The map bundles dense connections. File IDs are stable during one watcher run. A shared file shows matching contents only, with no assumption about who sent data to whom.
- Each file flows through its format to one review state. Uncited files have no observations. Any unreviewed observation keeps the file in review. The ring and top percentage count individual observations. The percentages inside the flow count file copies. Shared-only mode narrows the map while the top totals and session details retain their full scope.
- Session bars show events over the last 40 minutes. The activity chart shows recorded imports, drafts and reviews in one-minute buckets or two-minute buckets for the hour view. Each notebook contributes its latest 5,000 events at most. The reader accepts up to 24 notebooks with 10,000 files each and caps the snapshot at 12 MiB.

The reader opens registered and explicitly selected notebooks in read-only mode. Local outputs include notebook names, file types, anonymous file numbers, counts and event times. They omit evidence bodies, filenames, full fingerprints, observations, authorization notes and directory paths. Keep both formats private. The monitor cannot initiate jobs, approve observations or contact external services.

Run `python3 -m unittest -v tests.test_research_sessions tests.test_research_live` to test the reader, exports, discovery and local server. The server test needs permission to bind a temporary loopback port.

## Legacy API hardening

The existing API now binds to loopback by default, refuses non-loopback starts, rejects external clients and browser-origin requests, and requires a separately provisioned local bearer token (`REK_LOCAL_API_TOKEN`, at least 32 characters). Generate and store a strong random token privately in your normal secret manager; never put it in commits, logs or example files. Existing unauthenticated API clients and browser integrations will need updating; the new dashboard uses no API. No scanner endpoint behavior is expanded. Do not expose the legacy API through a proxy.

## Performance and additional checks

```sh
python3 -m unittest -v tests.test_research_workspace tests.test_research_review
# With existing API dependencies installed:
python3 -m unittest -v tests.test_local_api_guard
python3 notebook/research_benchmark.py --count 100
```

The benchmark uses only invented documentation records; report timing is a baseline for deciding whether a Go/Rust implementation is justified, not a scanning benchmark. The review tests include a fake local model reply and invalid output denial; an actual model is not necessary for these checks. The API tests exercise only its health route and startup refusal.

## Implementation status and limits

The standalone workspace, desktop interface, report integrity checks, local-only editorial adapter, synthetic benchmark, and API/scope restrictions constitute the current review branch. The desktop display and live local model require platform-specific validation. Existing full REK tool and playbook regression tests are separate and must be completed before merging. The separate experimental `rek_agent` package does not change this notebook's no-execution boundary; it is not yet full ARTEX parity and supplies no autonomous exploitation or external disclosure automation. Go/Rust and a separate web-service rewrite are deferred pending evidence of a bottleneck.

## Existing LLM configuration migration

The saved assistant settings now allow only nonsecret fields. Previously stored API credentials are ignored; resave settings to rewrite the configuration without those old fields. Rotate credentials if they may have been exposed. Provision any credential through a protected process environment; do not persist it in the workspace or settings JSON. The workspace's optional editorial helper does not use the legacy remote assistant or read its credentials.

Credential tests: `python3 -m unittest -v tests.test_research_config`.

The dashboard’s **Defensive references** button and `python3 notebook/research_references.py scope` provide a curated offline link index. It does not fetch pages or feed instructions to agents. Check the linked official policies when beginning a new authorized assessment.
