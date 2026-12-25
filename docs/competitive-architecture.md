# REK competitive architecture: ARTEX and XBOW

## External references checked

- ARTEX project: https://github.com/BaaRai/ARTEX
- ARTEX architecture: https://www.artex.sh/how-it-works
- Microsoft ARTEX analysis: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- XBOW platform: https://xbow.com/platform
- XBOW validation approach: https://xbow.com/blog/top-1-how-xbow-did-it
- XBOW safety/adjudication: https://xbow.com/blog/autonomous-agent-safety-guardrails
- XBOW agent alloys: https://xbow.com/blog/alloy-agents
- XBOW validation benchmarks: https://github.com/xbow-engineering/validation-benchmarks

Public claims are not treated as independently audited performance guarantees. XBOW's own benchmark repository says the original set is saturated and no longer discriminates between current systems.

## What drives their results

| Capability | ARTEX | XBOW | REK response |
| --- | --- | --- | --- |
| Persistent research loop | Planner issues intents as graph state changes | Coordinator debriefs and picks the next move | Multi-round planner with shared facts/findings and new-work stopping |
| Worker shape | Workers claim intents and run real tools | Many short-lived, narrow-objective agents with fresh context | One bounded `AdaptiveAgent` per specialist/challenger task |
| Shared memory | Linked asset and exploration graphs | Durable worldview after adjudicated debriefs | SQLite asset/task/evidence graph; separate hypothesis/experiment ledger remains required |
| Execution | Real shell and offensive tools | Standard/custom offensive tools and browser | Scoped HTTP/DNS/experiments now; sandboxed arbitrary execution remains the main gap |
| Validation | Findings bound to captured traffic and retesting | Independent deterministic exploit validators | Deterministic methods plus independent model challengers; more class-specific proof validators required |
| Context | Target scope, models, tools and policies | Docs, credentials, API specs, architecture, source and assessment guidance | Engagement profiles and methodology skills; richer API/source/context ingestion required |
| Scale | Concurrent workers and Go control plane | Hundreds/thousands of focused parallel tasks | Small bounded swarm; scale only after reliability and measured bottlenecks |
| Operator visibility | Console, traffic, coverage and approvals | Coordinator/agent debriefs and exploit traces | Drill-down agents/tasks/findings, live plans, tools, shared facts, traffic and replay |

## Priority gaps

1. **Independent proof, not just candidate generation.** Add exploit-specific deterministic validators, control comparisons, reproduction states, and report-readiness gates. Model challengers are useful but are not equivalent to proof.
2. **Sandboxed general execution.** Real tools and custom scripts need isolated workers, per-connection scope enforcement, resource limits and complete traffic capture. Regex checks alone are not a security boundary.
3. **Hypothesis and experiment lineage.** Record supports/contradicts relationships, controls, negative results and next-step reasons separately from assets.
4. **Context ingestion.** Accept API specifications, documentation, source repositories, approved identities, callbacks and operator research guidance with readiness checks.
5. **Research-value scheduling.** Prioritize narrow, high-value hypotheses and terminate low-value lanes early. Do not maximize agent count, requests, tokens or reports.

## Go and Rust strategy

Use existing engines at measured hot spots through fixed-argument adapters:

- **Findomain (Rust):** passive wildcard subdomain discovery.
- **Subfinder (Go):** optional additional passive discovery source.
- **Httpx (Go):** optional bounded HTTP metadata probing with an aggregate rate cap.

Python remains appropriate for orchestration, providers, durable state and UI. Go/Rust components do not replace model reasoning or evidence validation. Binary output is untrusted and must be normalized through the same positive scope gate. Optional binaries may be missing; deterministic Python fallbacks remain available.

## Evaluation rule

Compare systems on valid unique findings, false positives, coverage, time, model cost and operator time—not raw agent count or report volume. Use new blind and true-negative fixtures; do not rely on saturated public benchmark claims.
