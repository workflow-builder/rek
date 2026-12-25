# REK Review release plan

## Decision

Ship the offline reviewer as an **experimental maintainer tool** after a small pilot. The [defend command](defend.md) shares the review rules while keeping the scanning modules independent. The first release should prove that a maintainer can reconstruct a decision, identify missing evidence and avoid closing a ticket against an obsolete revision.

The demo shows workflow behavior on fictional data. It provides no estimate of real-world accuracy, impact or time saved. A high reported severity is a claim for a maintainer to assess. A useful outcome can be a lower rating or a decision to keep an issue open.

## Architecture in this checkout

```mermaid
flowchart LR
    A[Local workspace] --> B[Validate records]
    J[Build check records] --> B
    B --> C[Replay each issue]
    C --> D[Consult guide and prior decisions]
    D --> E[Compare current evidence]
    E --> F{Next step}
    F -->|Missing evidence| G[Request a review or result]
    F -->|Checks passed| H[Ask owner to sign off]
    F -->|Signed off| I[Stop and retain history]
    G -->|New record| B
    H -->|New record| B
    I -->|Later changes| B
```

| Responsibility | Implementation | Constraint |
| --- | --- | --- |
| State and decisions | [Shared engine](../review/agent.js) | Bounded replay. No execution of imported content. |
| Local context | Project guides and prior closed cases | Evidence never transfers between issues or revisions. |
| Maintainer controls | [Browser workspace](../review/index.html) | Changes remain in memory until exported. |
| Automation | [Defend CLI](../review/rek_defend.py) and [offline CLI](../review/cli.cjs) | Check batches can only add results. Defend adds persistent decisions, explicit maintainer feedback and optional advisory metadata. |
| Evaluation | [Tests](../review/test/agent.test.cjs) and [sample data](../review/example.js) | Reproducible without API keys or network services. |

The rules are deterministic. They choose an action and stop when an external decision or record is required. A model has no authority over severity, evidence or closure. No model is required for this release.

## Acceptance tests

- In the three-check fixture, exercise all 54 combinations of reviewed or unreviewed and missing, failing or passing results. Only the reviewed, all-passing combination can accept owner sign-off.
- Verify that a later failure reopens a signed-off issue. Verify that a new revision always starts with zero passing checks.
- Replay a check batch twice. The second import must leave the decision report unchanged. Reject a mixed batch containing stale evidence without modifying the workspace.
- Round-trip a workspace between browser and CLI. The queue, selected revision and supporting history must agree.
- Exercise the desktop and narrow-screen layouts without network access. Exported records must remain local unless a maintainer explicitly shares them.

## Pilot and release gates

The following numbers are proposed decision thresholds. They are not measured performance.

| Milestone | Work | Gate to advance |
| --- | --- | --- |
| 1. Offline baseline | Run the automated suite and browser walkthrough on the release candidate. | All checks pass. No early closures or stale evidence accepted. |
| 2. Maintainer pilot | Ask two maintainers to independently label the next action for 30 already resolved issues using only evidence available before closure. Use redacted copies with permission. | Resolve disagreements before comparing results. At least 27 of 30 next actions match the agreed labels. Zero unsupported sign-offs. |
| 3. Measure effort | Use comparable issue sets with and without the workspace. Alternate the order across reviewers. Record active review time and every correction. | Median review time improves by at least 20% and corrections do not increase. Publish sample size and observed counts alongside any percentage. |
| 4. Public preview | Provide a tagged release, fictional fixtures, a short walkthrough, contribution guidance and a private feedback channel. | A second maintainer reproduces the demo on a clean checkout. No private issue data appears in the release. |
| 5. Organization use | Bind decisions to authenticated identities and trusted build artifacts. Version guide policy and retain a protected event history. | Independently verify actor, revision, policy and evidence provenance before using results to authorize releases. |

If a gate fails, record the counterexample, add a regression fixture and repeat the relevant evaluation. Do not report a workflow benchmark as a discovery result.

## What to build next

1. **Build-system imports.** Map a participating project's existing test exports into the check format. Preserve run IDs, exact revision and completion times. Keep a preview of every state transition.
2. **Stronger local research.** Let maintainers curate versioned decision notes. Measure whether retrieved references help resolve disagreements. Always show the underlying evidence and distinguish prior decisions from current checks.
3. **Optional language assistance.** Evaluate summaries on redacted, approved examples only if reviewers identify a specific reading bottleneck. Require references to the record numbers for every claim. Keep the rules and owner sign-off authoritative.

The release decision should depend on reproducibility, maintainer effort and unsupported closures. Never use a quota for critical ratings.
