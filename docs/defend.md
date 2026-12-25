# REK defend

Use REK to decide what to do next with **existing issue records**. The command loads a local project, matches prior decisions, checks evidence for the current revision, consults any linked advisory metadata and orders the work. It stops when a new record or a human decision is needed.

Run from the repository root with Python 3.10+ and Node.js 22+. Python handles the CLI, SQLite, file monitoring and concurrent advisory lookups. A single Node process per batch evaluates the [same rules](../review/agent.js) as the browser. The command starts before optional scanner imports. No pip or npm installation is required.

## Try a complete example

Choose a new database path for the first command. The demonstration contains fictional issues.

```sh
python3 rek.py defend --demo --db demo.sqlite3
python3 rek.py defend --db demo.sqlite3 --checks review/example-checks.json
python3 rek.py defend --db demo.sqlite3 --history
python3 rek.py defend --db demo.sqlite3 --json
```

The first run selects ATL-248. The second moves that issue to sign-off and reopens ATL-224 after a failed rerun. The reopened case becomes the next priority and no longer supplies a successful precedent. Replay the same batch and the stored version stays unchanged.

Use `python3 rek.py defend --demo` for a single in-memory run. When using a database, pass `--demo` only for initialization.

## Use your project

1. Create a workspace in [REK Review](../review/index.html) or supply a [version 1 workspace file](review.md). Declare the expected regression checks in the guide for each issue.
2. Keep the workspace, feedback and database in a private directory. Initialize with `python3 rek.py defend --workspace project.json --db project.sqlite3`.
3. Add **existing** build results with `--checks results.json`. Only the current revision and registered check names qualify. Opposite outcomes on the same job reference require independent evidence. A failed or conflicting result invalidates prior sign-off.
4. Supply a JSON array of maintainer `assess`, `revision` or `signoff` events with `--feedback decisions.json`. Append each decision once. If supplied together, feedback is processed before check records. Submit sign-off separately after the supporting records exist.
5. Read `--history` for the last 20 changed batches. Use `--json` for structured output, including the active checks, sources, priority factors, rationale and earlier closed cases. Evidence numbers refer to one-based positions in the workspace event list.

The database holds one project. Reimported workspaces must retain all prior guides, issues and events in order. Append a new version of a guide under a new ID. To make changes in the browser, use `--export rek-workspace.json` with a new filename, edit that file in REK Review, save it and load the extended workspace with `--workspace`. Only workspace records travel in that file. Context, advisory metadata, extra holds and decision history stay in the database.

## Set impact and link a published advisory

Use `--context context.json` for a complete replacement of the two maps below. The example uses the fictional advisory ID from GitHub's documentation. Use the exact public ID, package and ecosystem approved for your ticket. No code or dependency inventory is inspected to find matches.

```json
{
  "impact": {"Exports": "essential", "Workers": "important"},
  "advisories": {
    "ATL-241": {"id": "GHSA-abcd-1234-efgh", "ecosystem": "npm", "package": "sample"}
  }
}
```

Unspecified components default to standard impact. The command orders open work by the sum below. Priority is an ordering aid, separate from severity.

| Factor | Contribution |
| --- | --- |
| Maintainer severity, or reported severity pending review | Low 1, medium 2, high 3, critical 4 |
| Business impact | Standard 0, important 1, essential 2 |
| Failed checks | 1 if present |
| Conflicting evidence | 1 if present |

Ties favor conflicts, then failures, then the review queue order. A maintainer rating takes precedence over a reported rating. Publisher disagreements are flagged for review. The agent never changes a rating on its own.

### Research options

- **Offline** — supply `--advisories records.json` with an array of existing public advisory objects. Local records are labeled as such. They are unverified assertions.
- **Online** — `--refresh` uses [GitHub's public advisory endpoint](https://docs.github.com/en/rest/security-advisories/global-advisories#get-a-global-security-advisory) to retrieve only the exact linked GHSA IDs. The request path contains the public ID. Project names, code, package names, check records and notes are not uploaded. The reader uses no token, rejects redirects and requests at most 32 distinct IDs with at most four concurrent requests per invocation.

An example local record for the context above follows.

```json
[
  {
    "ghsa_id": "GHSA-abcd-1234-efgh",
    "type": "reviewed",
    "severity": "moderate",
    "updated_at": "2025-10-01T00:00:00Z",
    "withdrawn_at": null,
    "vulnerabilities": [
      {"package": {"ecosystem": "npm", "name": "sample"}, "first_patched_version": "1.2.3"}
    ]
  }
]
```

A single matching first patched version is a reference for a maintainer to check against the supported release line. It is not a claim about the installed version. Missing, ambiguous, withdrawn or unreviewed guidance prevents the defend command from treating a linked issue as closed. A fresh valid advisory can clear that additional hold. The underlying owner decision remains in the history. The browser does not apply this additional policy.

Only fix metadata is cached. A refresh failure rejects the entire pending update. The last successful metadata stays available until you explicitly refresh it or supply a newer record. Check the recorded source and publisher date before acting.

## Watch local results

```sh
python3 rek.py defend --db project.sqlite3 --checks results.json --watch 5 --json
```

The watcher polls one local file every five seconds in this example. Publish complete JSON arrays by replacing the file atomically. It rejects invalid batches, retains the last valid state and waits for the next file change. Stop with Ctrl+C. The watcher sends no network requests and never executes checks.

A normal run returns 0 on success and 1 on invalid input or processing errors. With `--gate`, a valid empty or unresolved queue returns 2. Use the result as an advisory signal. Owner names are declarations, and local JSON and SQLite files are editable. There is no authentication, artifact verification or automatic patch application.

## Reproduce the evaluation

```sh
python3 -m unittest discover -s tests -v
node --test review/test/agent.test.cjs
python3 tests/benchmark_defend.py
```

The offline benchmark measures seven separate CLI runs at each size, including interpreter startup, validation, replay, in-memory persistence and JSON generation. It excludes network time and real build execution. The workspace limits are 1,000 issues, 10,000 events and 4 MiB per input file. Revisit the runtime choice if production measurements identify a bottleneck.
