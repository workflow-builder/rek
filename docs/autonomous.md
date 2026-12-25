# REK autonomous research architecture

> **Prototype reference only.** The proposed target architecture and full capability roadmap are in the [Autonomous Vulnerability Research Master Plan](autonomous-master-plan.md), currently awaiting review before implementation.

## Current milestone

REK now has a target-driven, bounded multi-agent hunting path with a live local console. It is an experimental research platform, not a claim of autonomous bug-bounty success or full ARTEX parity. No live-target validation has been performed during this build.

```sh
# Configure a model once; credentials stay in the environment.
python3 -m rek_agent models list

# Only the authorized target is required. The local dashboard opens by default.
python3 rek.py hunt example.com

# Terminal mode and an explicit published-program scope.
python3 rek.py hunt example.com --no-dashboard --scope scope.txt
```

Supplying `example.com` creates an exact-host allowlist. Supplying `'*.example.com'` creates a wildcard allowlist and should only be done when the program actually authorizes the apex and its subdomains. A program's real scope and exclusions always take precedence: use `--scope` and `--out-scope` when they differ from the target shorthand.

The console binds to loopback and uses a private per-launch token. Keep its URL private. REK stores run databases and review reports under `~/.rek/runs/` by default and never submits a report automatically.

## Execution model

```mermaid
flowchart LR
    U[Target + operator scope] --> P[Coverage planner]
    P --> Q[Deduplicated task queue]
    Q --> W1[Surface worker]
    Q --> W2[Web / JS workers]
    Q --> W3[Specialist workers]
    W1 --> G[(SQLite asset, task, event and evidence store)]
    W2 --> G
    W3 --> G
    G --> P
    P --> E[Evidence reviewer]
    E --> G
    G --> R[Deterministic review report]
    G --> D[Authenticated loopback dashboard]
    D --> H[Operator reproduction and verification]
```

- The **planner** is deterministic. It owns task creation, deduplication, concurrency and whole-run limits. A model cannot spawn an unbounded swarm.
- **Workers** receive one task and one relevant methodology skill. Each has turn, tool and token budgets and uses the shared scope, approval and noise controls.
- **Follow-up passes** are triggered by observed assets: API mapping and misconfiguration review for applications, takeover review for scoped subdomains, and bounded injection review for endpoints.
- The **evidence reviewer** can challenge candidates but cannot verify them. The reporter serializes stored state rather than inventing a narrative.
- The **operator** can stop a run and mark findings verified, rejected, fixed, or in need of review after independent reproduction.

## Evidence states

1. **Observed** — an HTTP/DNS response or worker event with provenance. HTTP and DNS tools return an `evidence_id` linked to the stored request and response.
2. **Candidate** — a model-recorded vulnerability hypothesis with mandatory verbatim evidence and an optional evidence reference. It is never automatically confirmed.
3. **Human-verified** — an operator has reproduced the issue and recorded a review decision through the dashboard or storage API.

The JSON report includes coverage, task status, candidate status, evidence references and a warning that candidates are not confirmed vulnerabilities. A high model-assigned severity is not a leaderboard-quality finding by itself.

## Autonomous execution boundaries

- Active tools fail closed without a positive scope.
- HTTP redirects are captured, not followed automatically. Each new destination requires a separate scope decision.
- Turbo permits only `GET`, `HEAD`, and `OPTIONS` through the built-in HTTP tool. State-changing methods require approval.
- The general shell never auto-runs in turbo mode. This is intentional until tool execution has a sandbox and per-connection egress enforcement; regex checks alone are not a security boundary.
- Passive subdomain discovery sends the scoped root domain to the fixed public `crt.sh` service and filters returned names through scope. It never accepts an arbitrary provider URL. Use `--no-osint` when that disclosure is not approved.
- Per-host pacing, retry backoff, per-worker budgets, reserved whole-run token limits, a one-hour default wall-clock limit, task caps and operator stop are always active. `--max-seconds` and the token options tune these limits per launch.
- Tool output is framed as untrusted content. Target text cannot grant scope, change evidence status, or approve commands.
- The dashboard requires loopback access, an accepted Host header and a per-launch token.
- Reports are local and manual disclosure is a separate human action.

## Methodology catalog

| Skill | Default scheduling |
| --- | --- |
| `attack-surface-mapping` | Initial worker |
| `web-app-mapping` | Initial worker |
| `js-secrets-triage` | Initial worker |
| `api-recon` | New application |
| `security-misconfiguration` | New application |
| `subdomain-takeover-hunt` | New scoped subdomain |
| `injection-review` | New endpoint, bounded read-only checks only |
| `finding-evidence` | Each candidate finding |
| `access-control-review` | Directed task after two operator-owned identities are supplied |
| `auth-session-review` | Directed task with approved test accounts |
| `client-side-security` | Directed task with browser support |
| `ssrf-review` | Directed task with an approved callback |
| `file-upload-review` | Directed task with approval for state changes |
| `cloud-exposure-review` | Directed task with ownership evidence |
| `source-code-review` | Directed task with operator-supplied source |

A loaded skill describes a methodology, not proof of coverage. Missing authentication, browser, callback, source, or tool context must be shown as a gap.

## Language and runtime strategy

Python currently provides the orchestration, provider adapters, storage, CLI and local web service. This is sufficient for the first milestone and avoids a rewrite while behavior is changing quickly.

Use the best existing implementation for performance-sensitive work:

- Integrate established **Go** tools such as httpx, subfinder, katana, dnsx and nuclei behind audited, sandboxed adapters rather than reimplementing them.
- Consider **Rust** for a future egress proxy, high-throughput parser, or evidence recorder if profiling shows Python is the bottleneck.
- Keep browser automation in Playwright/Chromium and static analysis in language-appropriate tools.
- Move shared storage to PostgreSQL only when multi-process scale or operational requirements justify it.

The `source-code-review` methodology covers Python, JavaScript, Java, Go, Rust, PHP, Ruby, C#, C and C++. It does not execute unknown builds, repository hooks or dependency scripts.

## Next engineering gates

1. **Sandbox and egress enforcement.** Disposable workers, per-connection scope checks, network filesystem isolation, resource limits and complete tool traffic capture. Do not enable unattended shell execution before this gate.
2. **Program profiles.** Import HackerOne/Bugcrowd scope and rules, preserve source URLs and retrieval time, enforce method/rate restrictions, and require review when policy changes.
3. **Authenticated research and dashboard approvals.** Operator-supplied account roles, browser capture, session isolation, MFA handoff, a persistent dashboard approval queue and explicit authorization for state-changing tests. Until that queue exists, interactive approval is available only with `--no-dashboard --autonomy approval`.
4. **Coverage and deduplication.** Parameter-level coverage, route fingerprints, duplicate clustering across workers, negative-result memory and evidence-based task selection.
5. **Specialist verification.** Deterministic replay, control requests, retest states, severity rationale and redacted report previews.
6. **Evaluation.** Reproducible local vulnerable-lab fixtures and authorized historical datasets. Measure true confirmed findings, false positives, unique coverage, cost and time. Do not benchmark by raw report count.
7. **Scale decisions.** Profile before choosing Go/Rust components or PostgreSQL. Keep all adapters independently testable offline.

A top-five researcher goal requires more than automation: novel research, careful scope selection, reproducible evidence, low duplicate rates, clear reports and consistent manual judgment remain decisive.
