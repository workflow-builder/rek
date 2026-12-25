# REK Review

## Start a review

Open `review/index.html` in a browser. The initial project and all twelve issues are fictional. Choose the project name and **New workspace** for your own records. Use **New issue** to supply an ID, summary, owner, component, reported severity and review guide.

The workspace lives in memory. **Save workspace** requests a JSON download. Confirm that the file landed before you close the tab. **Import** accepts either a workspace object to replace the current project or a check array to preview a batch against the current project. A decision report is a read-only summary and cannot restore a workspace.

Select a stage to filter. Press `/` to search by ID, owner, title, summary or component. The severity filter uses the maintainer's rating when available. The queue orders open issues by severity, then by failed check count. Ties preserve input order. Closed issues follow.

## How decisions work

The agent rebuilds each issue from its history whenever the workspace changes. It loads the assigned guide and links up to three other closed issues with the same component and guide, most recent sign-off first. Those links provide context only. The first unmet condition determines the next action.

| Stage | Condition | What happens next |
| --- | --- | --- |
| Needs review | No severity assessment | Record a rating and rationale. The original rating stays visible. |
| In progress | No revision | Record the change and a unique revision ID. |
| Verification | A check failed | Record a corrected revision or the result of a rerun on the same revision. |
| Verification | A check is missing | Attach the first missing result in guide order. |
| Sign-off | All required checks passed | The assigned owner reviews the evidence and records a decision. |
| Closed | The owner signed off | The agent stops. Any later valid assessment, revision or result reopens the issue. |

**Overview** shows the required checks and guide. **Agent decisions** explains the current recommendation. **History** retains past results, actors and references. The issue menu lets you record a new assessment or revision and download a plain-text handoff for internal review.

## Trust and limits

Use a trusted local workspace. Names, guide contents, outcomes and references are declarations. Typing the owner's name checks a string. It does not authenticate anyone. A person who can edit the JSON can change history. REK Review does not run builds, validate external artifacts, apply changes, or submit reports. Review the underlying build and change records independently before relying on them.

Treat exports as sensitive plain text. Use opaque references in place of logs, customer data or credentials. Keep workspaces outside the source tree. A new guide policy should use a new ID and a fresh review so the meaning of older decisions stays intact.

## Workspace format

Save this as a UTF-8 JSON file or export a workspace from the browser.

```json
{
  "version": 1,
  "project": "Example",
  "guides": [
    {
      "id": "export-v1",
      "name": "Export fidelity",
      "advice": "Compare the exported row count with the input.",
      "checks": ["Record count parity"]
    }
  ],
  "issues": [
    {
      "id": "EX-1",
      "title": "Last page missing",
      "summary": "The final export page is incomplete.",
      "area": "Exports",
      "owner": "Mira",
      "reported": "high",
      "guide": "export-v1"
    }
  ],
  "events": []
}
```

The engine accepts exactly these fields. IDs and revisions use 1–64 letters or digits from the ASCII alphabet, dots, underscores or hyphens and begin with a letter or digit. Titles allow 140 characters. Summaries, guide advice and notes allow 600. Evidence references allow 200. Other labels allow 100. Trim surrounding whitespace and use one line per field. Severity is `critical`, `high`, `medium` or `low`.

A workspace allows 4 MiB, 100 guides, 1,000 issues and 10,000 events. Every guide requires 1–24 distinct checks. Revisions are unique within an issue. Issue IDs and guide IDs are unique within their respective collections.

### Events

All records have `issue`, `type`, `actor` and `at`. Use UTC timestamps such as `2025-10-16T09:10:00Z` or `2025-10-16T09:10:00.123Z`. Supply events in chronological order per issue. Ties follow array order.

| Type | Additional required fields |
| --- | --- |
| `assess` | `severity`, `note` |
| `revision` | `revision`, `note` |
| `check` | `revision`, `name`, `result` (`pass` or `fail`), `reference` |
| `signoff` | `revision`, `note`. The actor must match the owner. |

Only the latest record for each named check on the current revision counts. If a job reference carries both pass and fail for the same check and revision, the outcome is conflicting. Resolve it with an independent result under a fresh reference or a new revision. A new revision clears every prior result from the active set. A sign-off cannot precede the supporting records.

For a batch, supply an array of `check` events like [the example](../review/example-checks.json). Match the issue ID, revision and check name exactly. Exact repeats of previously recorded events are ignored. One invalid new event rejects the entire batch. Use a fresh reference for every rerun. The [defend command](defend.md) can store and monitor this workspace.

## Command line

The browser and CLI share [the decision engine](../review/agent.js). Run these examples from the project root with Node.js 22 or later. Choose a private path for your own workspace.

```sh
node review/cli.cjs --help
node review/cli.cjs --demo --save demo-workspace.json
node review/cli.cjs demo-workspace.json --checks review/example-checks.json --save reviewed-workspace.json
node review/cli.cjs reviewed-workspace.json --json
node review/cli.cjs reviewed-workspace.json --gate
```

The CLI keeps changes in memory unless you specify `--save` with a **new** path. It refuses to overwrite files. The `--json` report on stdout includes counts, next issue ID, evidence, current recommendations and decision traces. Import summaries go to stderr. The exit code is 0 on success and 1 for invalid input or I/O errors. With `--gate`, an empty queue or any open issue returns 2. The demo intentionally returns 2. Use this as an advisory review signal only.

## Reproduce the checks

Run `node --test review/test/agent.test.cjs`. For a browser smoke test, import the example batch from the initial demo, inspect both stage changes, then record a fresh revision on ATL-248. Confirm zero of three checks carry over. Save and open the workspace again. The new revision should persist and the previous evidence should remain in History.
