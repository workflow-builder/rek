# REK Autonomous Vulnerability Research — Master Plan

**Status:** Review draft — architecture and capability plan only  
**Implementation:** Do not start these phases until the plan is reviewed and approved  
**Audience:** REK maintainers and the operator/researcher  
**Planning horizon:** Capability-driven milestones, not calendar promises

---

## 1. Executive decision

REK should become a complete vulnerability-research operating system for authorized engagements, not a chat wrapper around a few HTTP tools and not a collection of prompt files presented as agents.

The operator should be able to provide a target and an authorized engagement profile, launch REK, watch specialist agents build and test hypotheses in real time, inspect the underlying traffic and evidence, take over any investigation, and receive reproducible research findings for manual review and disclosure.

The plan does not permanently restrict REK to passive reconnaissance, GET requests, fixed payloads, or low-complexity scanner findings. It includes real shells, arbitrary tools and scripts, browser-driven research, authenticated testing, source-assisted analysis, advanced exploitation, protocol research, custom fuzzing, exploit validation, and post-exploitation research where the engagement permits it.

**Capability and execution policy are separate concerns.** Capabilities remain in the toolkit. An engagement profile selects and configures what may be used for a particular target; it does not determine the architecture's ceiling.

A top-five researcher position is an ambitious outcome, not an engineering guarantee. REK must optimize for novel, valid, well-explained findings and researcher leverage—not autonomous report volume.

---

## 2. Why the current prototype is not sufficient

The current implementation is a useful prototype only. It proves that a CLI can start a planner, workers can exchange state through SQLite, and a dashboard can display task activity. It does not yet prove meaningful vulnerability discovery.

| Area | Current prototype | Required research platform |
| --- | --- | --- |
| Reconnaissance | Basic HTTP/DNS tools and one CT adapter | Multi-source asset intelligence, active DNS, port/service discovery, crawling, screenshots, historical data, cloud and repository discovery |
| Execution | Built-in HTTP/DNS; general shell blocked in turbo | Real sandboxed shell, language runtimes, compiled tools, custom scripts, browser and exploit frameworks with recorded evidence |
| Agents | A few role labels using the same generic agent loop | Independent specialist agents with distinct tools, memory views, budgets, evaluation and success criteria |
| Planning | Fixed initial tasks and simple asset follow-ups | Goal decomposition, expected-value scheduling, dependency DAGs, negative-result memory, dynamic resource allocation and attack-chain planning |
| Web research | Prompt-level methodology documents | Executable methodologies with request builders, parsers, controls, differential analysis, validators and regression fixtures |
| Authentication | No account or session model | Multiple roles/tenants, session lifecycle, MFA handoff, authenticated browser capture and authorization matrices |
| Evidence | Small response previews in SQLite | Full-fidelity traffic and artifact store, browser/network traces, request replay, control comparisons, hashes and evidence lineage |
| Verification | Candidate flag and manual status | Deterministic reproduction, A/B controls, impact validation, deduplication, retest workflows and report-readiness checks |
| Coverage | Completed task count per asset | Route/method/parameter/role/protocol/technology coverage with explicit negative results and untested reasons |
| Deduplication | None | Exact fingerprints, root-cause clusters, cross-run similarity and public-disclosure similarity research |
| Memory | One local run database | Durable asset, exploration, evidence, policy, negative-result and researcher-memory stores |
| Dashboard | Agent cards and event log | Mission control, live graphs, traffic inspection, browser takeover, approvals, coverage, evidence, cost and report workspace |
| Evaluation | Unit tests with fake models | Known-vulnerability labs, blind fixtures, true-negative controls, reliability/cost/precision benchmarks and authorized pilot studies |
| Scale | Threads and SQLite | Durable queue, isolated workers, artifact storage, backpressure, resumability and measured Go/Rust components where justified |

**Conclusion:** the existing code should be treated as a UX/orchestration spike. Do not confuse more prompt files or more role labels with a substantial capability improvement.

---

## 3. Target outcomes

### 3.1 Operator outcome

From a single launch flow, the operator can:

1. Select or supply an authorized target and engagement profile.
2. See scope interpretation, available contexts, tool readiness and the initial research plan.
3. Start, pause, resume, steer or stop a run.
4. Watch goals, agents, tasks, requests, browser sessions, evidence and coverage change live.
5. Inspect why an agent chose an action and what actually happened—not merely read model commentary.
6. Take over a browser, terminal or investigation thread when specialist judgment is needed.
7. Review candidate findings, reproduction bundles, controls, duplicates and impact analysis.
8. Edit and export a report only after independent review.

### 3.2 Research outcome

REK should systematically improve at:

- Discovering new and changing attack surface before other researchers exhaust it.
- Combining source, runtime, historical and behavioral signals into non-obvious hypotheses.
- Testing authenticated and multi-role business logic that scanners miss.
- Reducing false positives through controls and deterministic validation.
- Remembering negative results so workers do not repeat dead ends.
- Recognizing root-cause duplicates across many endpoints.
- Selecting high-value research directions under a fixed compute/time budget.
- Producing concise, reproducible, impact-accurate research artifacts.

### 3.3 Explicit non-goals

- Claiming that model confidence is vulnerability verification.
- Treating raw nuclei/ZAP/sqlmap output as a finished finding.
- Measuring success by agent count, request count, token count or generated report count.
- Rewriting the entire system in Go or Rust before profiling shows a requirement.
- Calling a methodology “implemented” because a `SKILL.md` file exists.
- Automatically submitting reports as a prerequisite for the research platform.

---

## 4. Capability maturity model

Every advertised capability receives a maturity level in the dashboard and capability registry.

| Level | Meaning | Required evidence |
| --- | --- | --- |
| L0 — Idea | Named in a roadmap | Planned contract and research hypothesis |
| L1 — Adapter | CLI/API wrapper exists | Input/output schema and offline adapter tests |
| L2 — Method | Agent can execute a bounded methodology | Parser, controls, negative handling and synthetic tests |
| L3 — Lab proven | End-to-end discovery on deliberately vulnerable systems | Positive/negative lab matrix and reproducible evidence |
| L4 — Reliable | Repeatable across supported variants and failure modes | Reliability, false-positive, cost and recovery benchmarks |
| L5 — Field validated | Validated in an authorized real engagement after operator approval | Manually confirmed findings and documented limitations |

A feature page must not display a capability as “available” without its maturity, prerequisites and latest evaluation result.

---

## 5. Architecture overview

REK will use a modular control plane with independently isolated execution workers. Start as a local-first modular monolith; preserve clean interfaces so individual services can be extracted when measurements justify it.

```mermaid
flowchart TB
    UI[Mission Control UI] --> API[Control API / Event API]
    CLI[REK CLI] --> API
    API --> ENG[Engagement and Run Manager]
    ENG --> GOAL[Goal Decomposer]
    GOAL --> PLAN[Adaptive Research Planner]
    PLAN --> QUEUE[Durable Intent Queue]

    QUEUE --> SCHED[Worker Scheduler]
    SCHED --> W1[Recon Workers]
    SCHED --> W2[Web/API Workers]
    SCHED --> W3[Auth/Business Logic Workers]
    SCHED --> W4[Source/Cloud/Mobile/Binary Workers]
    SCHED --> W5[Verification/Reporting Workers]

    W1 --> SBX[Isolated Execution Runtime]
    W2 --> SBX
    W3 --> SBX
    W4 --> SBX
    W5 --> SBX

    SBX --> TOOLS[Shell / Runtimes / Scanners / Exploit Tools]
    SBX --> BROWSER[Playwright / Chromium]
    SBX --> PROXY[Recording Egress and Traffic Proxy]

    W1 --> GRAPH[Research State and Memory]
    W2 --> GRAPH
    W3 --> GRAPH
    W4 --> GRAPH
    W5 --> GRAPH

    GRAPH --> PLAN
    PROXY --> EVIDENCE[Evidence and Artifact Store]
    GRAPH --> EVIDENCE
    EVIDENCE --> VER[Verification and Dedup Engine]
    VER --> PLAN
    VER --> REPORT[Report Workspace]
    GRAPH --> UI
    EVIDENCE --> UI
    REPORT --> UI
```

### 5.1 Control plane responsibilities

- Engagement, program, identity and run configuration
- Goal decomposition and intent lifecycle
- Worker scheduling, leases, retries and cancellation
- Model profile routing and cost accounting
- Asset/exploration/policy graphs and coverage
- Event streaming and dashboard state
- Evidence references, review state and report generation
- Plugin, tool, skill and evaluation registries

### 5.2 Data plane responsibilities

- Real command and script execution
- Network access and protocol traffic
- Browser automation and authenticated capture
- Source analysis, fuzzing and exploit validation
- Full-fidelity request/response recording
- Resource limits, snapshots and worker cleanup

### 5.3 Initial deployment shape

- One operator and one local control plane
- PostgreSQL for durable metadata and queue state
- Local encrypted artifact store behind an S3-compatible interface
- Docker-based disposable workers as the first isolation backend
- Loopback web UI and CLI using the same API
- No Redis or distributed broker until measurements require one

### 5.4 Scale-out shape

- Multiple worker machines and browser pools
- PostgreSQL queue leasing or a measured broker migration
- S3-compatible evidence/artifact storage
- Dedicated Go/Rust traffic and high-throughput processing components
- Per-engagement worker namespaces and resource quotas

---

## 6. Research state and memory

A serious planner needs more than a list of assets and findings. REK will maintain linked models for target knowledge, research progress, evidence, policy and researcher learning.

### 6.1 Asset graph

Node types:

`organization`, `program`, `domain`, `subdomain`, `ip`, `service`, `application`, `api`, `endpoint`, `parameter`, `identity`, `role`, `tenant`, `cloud_resource`, `repository`, `package`, `mobile_screen`, `binary_function`.

Edges:

`contains`, `resolves_to`, `exposes`, `serves`, `accepts`, `belongs_to`, `authenticates_as`, `calls`, `depends_on`, `implements`, `derived_from`, `same_owner_as`.

Assets carry provenance, first/last seen, ownership confidence, technology observations and source references. Model-submitted observations do not silently become canonical facts without normalization and deduplication.

### 6.2 Exploration graph

Node types:

`goal`, `hypothesis`, `intent`, `observation`, `experiment`, `negative_result`, `candidate`, `validated_finding`, `operator_note`.

Edges:

`decomposes_to`, `tests`, `depends_on`, `observed`, `contradicts`, `supports`, `proves`, `invalidates`, `duplicates`, `supersedes`, `retests`.

This records why an action was taken, what it produced and what remains unknown.

### 6.3 Evidence and artifact store

Store full-fidelity artifacts outside row-oriented metadata:

- HTTP/WebSocket/gRPC requests and responses
- Browser events, screenshots, DOM snapshots and console output
- Commands, environment metadata, stdout/stderr and tool versions
- Source files, decompiler output and analysis indexes
- PoC inputs, generated test cases and fuzzing corpora
- Before/after state and control comparisons

Every artifact receives an immutable ID, content hash, timestamp, run/task/agent identity and redaction policy. Reports reference evidence IDs rather than embedding uncontrolled raw secrets or personal data.

### 6.4 Coverage ledger

Coverage is multidimensional:

- Asset and application
- Route, method and parameter
- Role, tenant and identity context
- Protocol and content type
- Technology and vulnerability class
- Test result: success, negative, inconclusive, blocked, unsupported
- Reason for any untested dimension

A completed agent task does not automatically mean the underlying dimension is covered.

### 6.5 Negative-result memory

Store normalized experiment fingerprints and outcomes so REK avoids repeating work:

- Exact request and normalized semantic request
- Tool/template/version and payload family
- Identity/role context
- Result and confidence
- Expiry or invalidation conditions

New application revisions, relevant configuration changes or new techniques can invalidate old negative results.

### 6.6 Researcher memory

Persist operator-approved knowledge across runs:

- Program-specific quirks and rules
- Useful account/tenant configurations
- Root-cause and duplicate decisions
- Effective methodology variants
- Known false-positive patterns
- Operator corrections and report feedback

Memory is evidence-linked and versioned. It is not an unreviewed model-generated instruction channel.

---

## 7. Agent swarm design

Agents differ by tools, state views, success criteria and evaluation—not just by name or system prompt.

| Agent | Primary responsibility | Important outputs |
| --- | --- | --- |
| Engagement interpreter | Normalize target, program policy, identities and constraints | Machine-readable engagement profile, readiness gaps |
| Goals agent | Translate the objective into measurable research goals | Goal DAG and completion criteria |
| Research strategist | Select promising lanes using assets, change and historical signals | Ranked research portfolio |
| Planner | Convert state changes into bounded intents and dependencies | Prioritized intent DAG |
| Coverage critic | Identify untested dimensions and premature completion | Coverage gaps and replan requests |
| Asset mapper | Domains, DNS, IP, services and ownership | Canonical asset graph |
| Web crawler | Routes, forms, parameters and client behavior | Application and endpoint inventory |
| API specialist | REST, GraphQL, WebSocket, SSE and gRPC | Schema, operations and protocol coverage |
| JavaScript analyst | Bundles, source maps, secrets, routes and client sinks | Code-derived assets and observations |
| Service specialist | Non-HTTP services and network protocol surface | Service tests and evidence |
| Authentication specialist | Login, recovery, MFA, OAuth/OIDC/SAML and sessions | Authentication state model and test results |
| Authorization specialist | IDOR/BOLA/BFLA, roles and tenant isolation | Authorization matrix and controlled comparisons |
| Business-logic specialist | Workflow, state machines, races and economic invariants | Hypotheses and controlled workflow experiments |
| Browser researcher | Dynamic crawling, DOM sinks and authenticated browser actions | Browser trace and interactive evidence |
| Injection specialist | SQL/NoSQL/template/command/XML and related families | Differential experiments and validators |
| Client-side specialist | XSS, DOM, postMessage, CSRF, CORS and browser storage | Source/sink traces and browser proof |
| Request-smuggling specialist | HTTP parser discrepancies and proxy behavior | Controlled desynchronization experiments |
| Cloud specialist | AWS/Azure/GCP/Kubernetes and serverless | Resource exposure and identity-path research |
| Source reviewer | Polyglot source-to-sink and configuration analysis | Reachability evidence and runtime hypotheses |
| Supply-chain analyst | Dependencies, build pipelines, packages and repository exposure | SBOM, advisory and provenance analysis |
| Mobile specialist | Android/iOS static and dynamic analysis | App attack surface and platform evidence |
| Binary/protocol specialist | Native code, reverse engineering and custom protocols | Function/protocol models and fuzzing inputs |
| AI-application specialist | LLM tools, RAG, prompt/data boundaries and model APIs | AI-specific trust and authorization tests |
| Exploit researcher | Convert a validated weakness into bounded proof of impact | Reproducible exploit experiment and artifacts |
| Verification agent | Reproduce candidates with independent controls | Verification state and reproducibility report |
| Deduplication agent | Cluster same root cause and cross-run duplicates | Duplicate graph and novelty assessment |
| Retester | Re-run previous findings after changes | Reproducible/fixed/inconclusive state |
| Reporter | Assemble evidence-backed research artifacts | Report draft and reproduction bundle |
| Operator copilot | Accept hints, explain state and coordinate takeover | Human decisions and updated goals |

### 7.1 Worker contract

Each worker invocation receives:

- One intent with explicit completion criteria
- Relevant graph slices, not the entire database
- Assigned assets and identity contexts
- Approved tools and methodology versions
- Independent compute/network/token budgets
- A structured result schema for observations, experiments and candidates

A worker may request follow-ups but cannot directly create unlimited agents. The planner validates, deduplicates and prioritizes those requests.

### 7.2 Swarm coordination

- Per-asset and per-account locks for incompatible experiments
- Dependency DAGs for ordered research chains
- Work stealing for idle compatible workers
- Worker leases, heartbeats and resumable checkpoints
- Backpressure when traffic, artifacts or model spend grow too quickly
- Failure isolation so one tool/model failure does not stop unrelated lanes
- Speculative execution only for high-value hypotheses with cheap duplicate suppression

### 7.3 Planner objective

A starting scheduling model:

```text
expected_value =
    probability_of_valid_result
  × expected_impact
  × novelty_score
  × coverage_gain
  × researcher_time_saved
  ÷ estimated_total_cost
```

Total cost includes model spend, execution time, request budget, duplicate probability and operator attention. These weights must be calibrated using benchmark outcomes, not chosen to look scientific.

The planner explains priority changes through visible factors rather than exposing hidden chain-of-thought.

---

## 8. Real execution engine

This is the highest-priority capability gap. Agents must be able to run real research tools and custom experiments; otherwise advanced skills are only documentation.

### 8.1 Execution interfaces

Support a common asynchronous execution record for:

- Shell commands (`bash`, `zsh`, `pwsh` where available)
- Python, Node.js, Ruby, Perl and other scripting runtimes
- Go and Rust binaries, including project-built tools
- Java/JVM, .NET, PHP and native executables
- Browser/Playwright actions
- Raw TCP/UDP and protocol clients
- Long-running fuzzers and streaming parsers
- Local source-analysis services such as CodeQL, Semgrep and Ghidra

### 8.2 Worker image model

Use versioned tool images instead of installing into the operator's host:

- `rek-worker-base`: shell, Python, Node, common parsers and REK SDK
- `rek-worker-recon`: Go recon tools, DNS and network utilities
- `rek-worker-web`: browser, proxy clients, HTTP and API tooling
- `rek-worker-exploit`: approved exploit and protocol frameworks
- `rek-worker-source`: CodeQL, Semgrep, language analyzers and build tools
- `rek-worker-mobile`: Android/iOS analysis tooling where supported
- `rek-worker-binary`: Ghidra, debuggers, disassemblers and fuzzers

Images have SBOMs, immutable versions and offline installation tests. A tool manifest describes binary path, version, parser, resource class and result schema.

### 8.3 Isolation backends

| Backend | Initial use | Later use |
| --- | --- | --- |
| Docker containers | Local disposable workers and CI | Standard tool images |
| Container + scoped egress proxy | Network-capable research runs | Per-intent egress and traffic capture |
| MicroVM backend | Higher-risk exploit execution | Stronger isolation for untrusted code |
| Remote worker | Additional compute/browser capacity | Authenticated multi-machine execution |

Isolation enables broader research capabilities; it is not a substitute for capability development.

### 8.4 Egress and recording proxy

The data plane should capture actual worker traffic, not only the small subset issued through a built-in HTTP helper.

- HTTP(S) proxy and transparent egress path
- Scope and policy decisions per connection and redirect
- DNS resolution and destination audit
- Full request/response bodies with bounded spill-to-disk
- WebSocket and raw-protocol metadata
- Artifact hashing and streaming upload
- Per-host concurrency/rate configuration from the engagement profile
- Worker-specific credentials and proxy certificates
- Redirect replay and exact-request reproduction

A Go implementation is a candidate for rapid integration; a Rust implementation is a candidate if profiling shows throughput, streaming or memory benefits.

### 8.5 Execution SDK

Every adapter implements:

```text
validate_input → prepare → execute → stream_events → parse_output
→ link_evidence → classify_result → checkpoint → cleanup
```

Adapters support timeouts, cancellation, structured errors, output limits, tool versions, idempotency and synthetic fixtures. No adapter is considered complete if it only returns raw stdout to the model.

---

## 9. Program and engagement profiles

The target-only experience should load a reusable profile rather than forcing the operator to reconstruct context on every run.

### 9.1 Profile contents

- Platform, program and source URLs
- In-scope and out-of-scope assets with asset types
- Allowed and prohibited test methods
- Request rate, concurrency and time-window settings
- Authentication contexts and role/tenant mappings
- Approved callback infrastructure
- Source repositories and supplied binaries
- Contact/disclosure preferences
- Operator notes and prior research links

### 9.2 Importers

Build versioned importers for:

- HackerOne structured scopes and policy data
- Bugcrowd scope and rules exports
- Intigriti, YesWeHack and custom JSON where useful
- Manual YAML/JSON profiles
- Existing REK `scope.txt` files

Importers preserve raw source, normalized interpretation, retrieval time and differences between versions. The operator reviews ambiguous or changed rules.

### 9.3 Execution profiles

Profiles are capability configurations, not separate versions of REK:

- Passive intelligence
- External web recon
- Active web/API research
- Authenticated multi-role research
- Source-assisted research
- Mobile/binary/protocol research
- Exploit validation
- Comprehensive authorized research

The comprehensive profile can use the complete execution engine and any enabled skill. A restrictive engagement affects only that run's profile.

---

## 10. Methodology and skill system

### 10.1 From documents to executable skills

A complete skill package contains:

```text
skills/<skill-name>/
  manifest.yaml          # version, inputs, roles, tools, prerequisites, maturity
  SKILL.md               # researcher-facing methodology and decision guidance
  planner.py             # optional intent generation from graph state
  experiments.py         # request/test construction and controls
  parsers.py             # typed tool and response parsing
  validators.py          # evidence and success conditions
  fingerprints.py        # exact and root-cause deduplication
  fixtures/              # positive, negative and variant fixtures
  tests/                 # offline unit and integration tests
  evaluation.yaml        # lab matrix and acceptance thresholds
```

A prompt-only skill can guide exploration but cannot display a maturity above L1.

### 10.2 Skill lifecycle

`draft → adapter-tested → lab-proven → reliable → field-validated → deprecated`

Skills are versioned, signed by their author and evaluated before promotion. Validated operator feedback can propose a new version; agents do not silently rewrite production methodologies during a run.

### 10.3 Methodology composition

Skills should expose reusable building blocks:

- Baseline and control requests
- Identity/role comparison
- Parameter mutation
- Response normalization and semantic diffing
- Source/sink tracing
- Evidence extraction
- Negative-result fingerprinting
- Candidate and duplicate clustering
- Retest and fixed-version comparison

This avoids implementing a separate agent loop for every vulnerability class.

---

## 11. Capability and skill catalog

The following is the planned research surface. Each row becomes one or more versioned capability packages with its own evaluation matrix.

### 11.1 Asset and external intelligence

| Capability | Examples |
| --- | --- |
| Passive domain intelligence | CT, DNS history, search indexes, public datasets and certificate analysis |
| Active DNS research | Enumeration, permutation, resolution, wildcard detection, DNS zone and record analysis |
| Network/service mapping | IP/ASN context, port/service/version discovery, TLS and non-HTTP protocol fingerprinting |
| Web discovery | Browser and non-browser crawling, forms, routes, parameters, files and virtual hosts |
| JavaScript intelligence | Bundles, source maps, runtime config, endpoints, secrets and source/sink flows |
| Historical surface | Archived URLs, parameters, JavaScript and technology changes |
| Repository intelligence | Public repositories, leaked configuration, package ownership and exposed development artifacts |
| Cloud asset intelligence | Storage, CDN, serverless, Kubernetes and account/resource relationships |
| Change monitoring | New assets, DNS, certificates, routes, scripts, schemas, headers and technology changes |
| Ownership analysis | Distinguish customer-owned assets from vendors and unrelated third parties |

### 11.2 Web and API vulnerability research

| Family | Required methodology coverage |
| --- | --- |
| Injection | SQL, NoSQL, LDAP, XPath, command, template, expression language and ORM-specific variants |
| XML and structured parsers | XXE, XInclude, schema/parser differentials and deserialization boundaries |
| Server-side request | SSRF, URL parser confusion, redirects, protocol handlers and callback correlation |
| Client-side execution | Reflected/stored/DOM XSS, mutation XSS, postMessage and dangerous DOM sinks |
| File handling | Upload, download, traversal, include, archive extraction and content-type confusion |
| Authorization | IDOR/BOLA/BFLA, function/object/property-level controls and tenant isolation |
| Authentication | Recovery, MFA, session rotation, token handling, OAuth/OIDC/SAML and SSO flows |
| Business logic | Workflow bypass, state transitions, price/quantity/limits, races and invariant violations |
| Browser policy | CSRF, CORS, CSP, clickjacking, cache controls and cross-origin data flows |
| HTTP semantics | Request smuggling, response splitting, host routing, cache poisoning/deception and parser gaps |
| API protocols | REST, GraphQL, WebSocket, SSE, gRPC and custom binary/JSON protocols |
| Platform configuration | Debug modes, exposed actuators, default consoles, directory indexing and sensitive metadata |
| Known vulnerability research | Version-to-advisory mapping, patch diffing, exploit adaptation and independent validation |
| Chained weaknesses | Combine low-severity observations into evidence-backed multi-step attack paths |

### 11.3 Source and supply-chain research

- Polyglot source-to-sink analysis for Python, JavaScript/TypeScript, Java, Go, Rust, PHP, Ruby, C#, C/C++, Swift, Kotlin, Scala and Elixir
- Framework-specific route, middleware, serializer, ORM and authorization models
- Semgrep/CodeQL rules with reachability review
- Dependency/SBOM analysis and malicious-package research
- Public and private repository configuration analysis
- Patch-diff and variant analysis
- CI/CD workflow and build-provenance analysis
- Native-code review with Ghidra and targeted decompilation
- Runtime correlation so static patterns are not promoted without reachability evidence

### 11.4 Cloud and infrastructure research

- AWS, Azure and GCP resource exposure and configuration analysis
- IAM role, trust and privilege-path analysis
- Kubernetes API, workload, service account and admission configuration
- Container and registry exposure
- Serverless event, permission and trigger analysis
- Metadata and internal service boundaries where authorized
- CI/CD and deployment identity paths
- Cloud logs and evidence comparison for validation

### 11.5 Mobile, desktop and binary research

- Android APK static analysis, manifest/components, deep links, storage and network configuration
- iOS package and platform-boundary analysis where tooling permits
- Dynamic instrumentation with Frida/Objection in controlled environments
- Electron and desktop trust boundaries, IPC and update flows
- Native binary attack-surface ranking and targeted reverse engineering
- Grammar and structure-aware fuzzing for custom protocols and parsers
- Coverage-guided fuzzing for high-value native components

### 11.6 AI-application research

- Prompt/data/tool trust boundaries
- Indirect prompt injection through retrieved or target-controlled content
- RAG tenant isolation and data-source authorization
- Tool invocation and MCP authorization
- Model/API quota, billing and abuse controls
- Sensitive-data exposure through context, logs and model output
- Agent workflow and cross-plugin attack paths

### 11.7 Credential and post-exploitation research tracks

Implement as separately versioned research tracks where the engagement explicitly includes them:

- Credential and account-recovery resilience testing
- Password-spray/brute-force controls with supplied test identities and configured limits
- Credential reuse and identity-boundary analysis
- Post-authentication privilege and attack-path validation
- Persistence and lateral-movement impact validation in suitable authorized environments
- Credential/secret access and cleanup evidence

These tracks are not necessary for most web bug-bounty programs, but excluding them architecturally would unnecessarily cap REK's research potential.

---

## 12. Verification, exploitation and evidence

### 12.1 Finding lifecycle

```text
hypothesis
  → observed
  → candidate
  → reproduced
  → impact_validated
  → operator_verified
  → report_ready
  → manually_submitted
  → retested / fixed / duplicate / not_applicable
```

Transitions are event-sourced. Each transition identifies the actor, evidence and reason. Models may propose transitions supported by validators; the operator controls external disclosure state.

### 12.2 Experiment design

A serious finding should capture relevant combinations of:

- Baseline request and experimental request
- Control input and test input
- Unprivileged and privileged context
- Same-role/different-tenant and cross-role comparisons
- Before/after state
- Expected negative response
- Independent replay result
- Alternative explanations considered

### 12.3 Exploit validation framework

Each exploit module declares:

- Preconditions and required context
- Exact affected asset/version/operation
- Input and expected observable effect
- Control experiment
- Impact assertion
- Artifact and evidence extractors
- Cleanup or restoration behavior where applicable
- Repeatability and timeout behavior
- Lab fixtures and negative controls

The framework supports bounded custom scripts and real exploit frameworks. Validation should establish impact without automatically maximizing damage or collecting unrelated data.

### 12.4 Replay and retest

- Replay exact recorded requests with selected identity/context
- Show response differences against the original evidence
- Re-run after application or policy changes
- Mark `still_reproducible`, `fixed`, `changed`, or `inconclusive`
- Preserve original evidence even when a later result changes

### 12.5 Report readiness checks

A report cannot become `report_ready` without:

- A scoped affected asset
- Clear vulnerability class and title
- Reproduction steps with required context
- Evidence references and, where needed, sanitized request/response excerpts
- Impact analysis separated from assumptions
- Duplicate assessment
- Severity rationale
- Limitations and untested claims
- Remediation direction
- Operator approval

---

## 13. Novelty and duplicate intelligence

### 13.1 Exact fingerprints

Normalize method, scheme, host, route template, parameter names/types, relevant headers, payload family and root cause. Use these to suppress exact repeat experiments and findings.

### 13.2 Root-cause clusters

Cluster issues that share a middleware, authorization interceptor, template, shared controller, library, cloud policy or deployment configuration. One root cause may affect hundreds of routes without representing hundreds of unique findings.

### 13.3 Semantic similarity

Use response structure, source snippets, stack traces, route behavior and evidence features to suggest near-duplicates. Similarity is a review aid; it does not silently merge distinct assets or impacts.

### 13.4 Public-research similarity

Index permitted public advisories, writeups and disclosed reports to answer:

- Has this exact root cause been publicly reported?
- Is the application version different?
- Is this a new variant or bypass of a previous fix?
- Which techniques have already been exhausted on this technology?

Retain source links and dates. Public similarity should guide research, not create a finding automatically.

### 13.5 Novelty scoring

Inputs can include:

- Recently discovered or changed assets
- New routes/parameters or technology versions
- Source/runtime mismatch
- Unusual behavior not explained by common scanner signatures
- Patch-diff and advisory gaps
- Low similarity to prior local and public findings
- Coverage left by common automated tools

Novelty affects planner priority but does not inflate severity.

---

## 14. Adaptive research strategy

### 14.1 Change-driven research

Continuous or scheduled runs compare:

- Domains, DNS and certificate state
- HTTP technologies, headers and cookies
- Routes, methods, parameters and schemas
- JavaScript bundles and source maps
- Repository and dependency state
- Cloud configuration and public exposure
- Prior negative results and finding status

New changes invalidate affected negative results and trigger targeted replans instead of repeating an entire engagement.

### 14.2 Hypothesis generation

Generate hypotheses from linked signals:

- Source says a route requires a role; runtime route lacks the same middleware.
- Two object identifiers have different semantics across tenant contexts.
- JavaScript exposes a hidden operation absent from API documentation.
- A patch adds a validation check in one handler but not a sibling handler.
- A cache key differs from the authorization key.
- A parser accepts multiple representations of the same URL or identifier.

Each hypothesis includes falsifiable predictions and a cheap first experiment.

### 14.3 Research-chain planning

Represent multi-step investigations as DAGs rather than independent scans. The planner should understand prerequisites, branch points, failed assumptions and alternate paths.

### 14.4 Operator learning loop

Operator actions become structured feedback:

- Accepted/rejected candidate
- Duplicate/not-duplicate decision
- Severity correction
- Useful/dead-end methodology
- Program-specific quirk
- Report rejection reason

Use this feedback to rank future intents and propose skill changes. Measure improvement on held-out cases before promoting it.

---

## 15. Model and provider strategy

### 15.1 Task-based routing

| Work | Model requirement |
| --- | --- |
| High-volume classification and extraction | Fast local or low-cost hosted model |
| Planner and business-logic reasoning | High-capability reasoning model |
| Source-to-sink analysis | Long-context/code-capable model |
| Browser and tool-heavy workers | Reliable tool-calling model |
| Verification and reporting | Evidence-faithful model with deterministic checks |
| Offline/sensitive contexts | Local Ollama/LM Studio/vLLM profiles |

### 15.2 Provider pool

- Ordered failover and round-robin worker rotation
- Per-profile rate, quota, cooldown and error tracking
- Provider-independent tool schema and transcript
- Per-role overrides and cost ceilings
- Model/version recorded on every agent decision and report draft

### 15.3 Model independence

No model has direct database credentials, host secrets, arbitrary network access or authority to alter its assigned engagement profile. Tools mediate actions and typed state updates.

### 15.4 Self-improvement without drift

- Transcripts and outcomes become evaluation datasets.
- Prompt/model/skill changes are tested against fixed and newly added cases.
- Production updates require measured improvement and an explicit version.
- Failed experiments remain searchable so the system does not relearn the same dead end.

---

## 16. Mission-control dashboard

The dashboard is an operator research environment, not only a visualization of agent logs.

### 16.1 Required views

| View | Operator questions answered |
| --- | --- |
| Run overview | What is running, complete, blocked, costly or waiting for me? |
| Agent swarm | Which specialist is doing what, with which model and budget? |
| Research graph | Which goals, hypotheses, experiments and findings are connected? |
| Asset/coverage graph | What exists, what has been tested, and what remains untouched? |
| Traffic workbench | What exact requests/responses occurred, and can I replay them? |
| Browser studio | What did the agent see, and can I log in or take over? |
| Terminal/session view | What command ran, in which image, with what output and exit state? |
| Findings queue | What is a hypothesis, candidate, reproduced issue or report-ready item? |
| Evidence viewer | Which artifacts prove or contradict this claim? |
| Deduplication | Which findings share a root cause or prior disclosure? |
| Program profile | What scope, methods, identities and limits govern this run? |
| Model/cost center | Which provider and skill consumed time and money? |
| Report workspace | Can I edit, verify, export and track the final research artifact? |
| Capability registry | Which skills are installed and at what maturity level? |
| Evaluation center | How did this version perform on the lab and historical benchmarks? |

### 16.2 Live interaction

- Start, pause, resume, stop and clone runs
- Add an operator hint or new goal without restarting
- Reassign priority or model profile
- Approve a pending tool/browser/exploit action where the profile requires it
- Take over and hand back browser sessions
- Replay requests and inspect diffs
- Mark false positives and duplicates with reasons
- Compare two runs on the same target

### 16.3 Event architecture

Use durable typed events with sequence IDs and WebSocket/SSE replay. The UI must not lose state because a browser reconnects. Events include run, agent, task, tool, model, evidence and artifact references.

---

## 17. Language and technology decisions

### 17.1 Principle

Choose languages for measured system requirements, not aesthetics. Capability gaps take priority over rewrites.

| Component | Initial choice | Evaluation path |
| --- | --- | --- |
| Agent/planner/skill SDK | Python | Retain unless concurrency, packaging or profiling demonstrates a control-plane limitation |
| CLI/control API | Python + FastAPI | Go extraction is possible after API contracts stabilize |
| Dashboard | TypeScript + React/Next.js or a lightweight equivalent | Optimize operator workflow before framework complexity |
| Durable metadata/queue | PostgreSQL | Add a dedicated broker only after queue benchmarks require it |
| Evidence/artifacts | Local encrypted files behind S3 interface | S3-compatible storage for scale-out |
| Browser automation | Playwright + Chromium | Dedicated browser pool for scale |
| Tool execution | Docker images + language runtimes | MicroVM backend for higher-risk code |
| Recon ecosystem | Existing Go tools through versioned adapters | REK should not reimplement mature Go tools unnecessarily |
| Traffic/data plane | Go or Rust prototype after requirements are measured | Rust for streaming/performance if it wins benchmarks |
| Native analysis/fuzzing | Existing C/C++/Rust ecosystems behind workers | Add only when a research use case justifies it |

### 17.2 When to choose Go

Use Go for components that need simple deployment, strong network libraries, high concurrency and easy integration with the existing recon ecosystem.

### 17.3 When to choose Rust

Use Rust for components with measured high-throughput parsing, proxying, memory-safety or fuzzing requirements where development complexity is justified.

### 17.4 Rewrite gates

Before replacing a Python component, record:

- Measured bottleneck and workload
- Expected operational improvement
- Interface compatibility plan
- Migration and regression strategy
- Feature-delivery opportunity cost

---

## 18. Implementation roadmap

Each phase ends with a visible capability demonstration and evaluation, not merely merged classes.

### Phase 0 — Architecture baseline and prototype reset

**Deliverables**

- Approved version of this plan
- Architecture decision records for storage, queue, worker API, evidence model and dashboard
- Capability registry with current L0/L1 status
- Golden schemas for intents, experiments, evidence, findings and events
- Baseline test suite and repository consolidation

**Exit gate**

- Stakeholders can distinguish existing prototype behavior from planned capabilities.
- No ambiguous “agent” or “skill” claims remain in product documentation.

### Phase 1 — Durable control plane

**Deliverables**

- PostgreSQL schema and migrations
- Engagement/run/intent/event repositories
- Durable worker leases, cancellation and resume
- Typed APIs and event replay
- Migration path from prototype SQLite runs

**Capability demo**

- Start a multi-worker run, stop the control plane mid-task, restart it and observe state recovery without duplicate completed intents.

### Phase 2 — Real execution and evidence plane

**Deliverables**

- Disposable worker images and execution SDK
- Shell and language-runtime execution
- Egress/traffic recording and artifact storage
- Tool manifests, structured output parsers and cancellation
- Model-independent tool protocol

**Capability demo**

- A worker runs a real recon tool and a custom script; the dashboard displays command, environment, traffic, parsed output and replayable evidence.

**Exit gate**

- The majority of research traffic can be reconstructed from captured artifacts, not only model summaries.

### Phase 3 — Full reconnaissance engine

**Deliverables**

- Multi-source passive and active asset discovery
- DNS/permutation/wildcard handling
- HTTP/service fingerprinting and screenshot capture
- Browser/non-browser crawling and JavaScript analysis
- Change detection and canonical asset/coverage graphs

**Capability demo**

- Against a local multi-application lab, REK discovers applications, routes, parameters and technology relationships, including sources omitted by the basic CT prototype.

### Phase 4 — Mission-control dashboard

**Deliverables**

- Run/swarm/research/asset/coverage views
- Traffic and evidence workbench
- Terminal and browser session views
- Operator hints, approvals and takeover
- Model/cost and capability registry views

**Capability demo**

- An operator follows one hypothesis across agents, inspects traffic, takes over a browser, resumes the worker and sees the resulting evidence linked correctly.

### Phase 5 — Core web/API research packs

**Deliverables**

- Executable injection, XSS, SSRF, upload/file, authorization and API methodologies
- Baseline/control framework and semantic response diffing
- Request and parameter mutation engine
- Typed validators and negative-result fingerprints

**Capability demo**

- REK finds known lab issues and rejects matching true-negative controls without operator-written requests.

**Exit gate**

- Each advertised pack reaches at least L3 with positive and negative fixtures.

### Phase 6 — Authenticated and business-logic research

**Deliverables**

- Account/role/tenant context model
- Session capture and browser handoff
- Authorization matrix and workflow/state-machine modeling
- Race and invariant experiment support

**Capability demo**

- REK uses two or more lab identities to identify a cross-role or cross-tenant authorization defect and proves it with paired requests.

### Phase 7 — Advanced HTTP and protocol research

**Deliverables**

- Request smuggling, cache, host-routing and parser-differential packs
- WebSocket, SSE, GraphQL and gRPC research tools
- Custom protocol SDK and fuzzing harnesses

**Capability demo**

- REK discovers and validates a protocol-specific issue in a controlled lab with complete raw traffic evidence.

### Phase 8 — Source-assisted and supply-chain research

**Deliverables**

- Polyglot repository indexing and source-to-sink analysis
- CodeQL/Semgrep/Ghidra adapters
- Patch-diff, dependency and CI/CD research packs
- Runtime hypothesis handoff to web/API workers

**Capability demo**

- REK identifies a reachable source-level weakness, generates a runtime experiment and validates it against the corresponding lab application.

### Phase 9 — Cloud, mobile, binary and AI-application tracks

**Deliverables**

- Cloud/IAM/Kubernetes research packs
- Android/iOS/Electron research adapters
- Native binary/protocol analysis and fuzzing support
- AI application trust-boundary packs

**Capability demo**

- Each supported track completes one end-to-end lab scenario with its own evidence model; unsupported tracks remain visibly unavailable rather than simulated.

### Phase 10 — Adaptive memory, novelty and deduplication

**Deliverables**

- Negative-result invalidation
- Exact and root-cause duplicate clustering
- Public-research similarity index
- Novelty scoring and expected-value planner
- Operator-feedback evaluation loop

**Capability demo**

- A repeated run avoids prior dead ends, clusters shared root causes and prioritizes a newly changed route over previously exhausted work.

### Phase 11 — Verification, reporting and retest center

**Deliverables**

- Reproduction and control bundles
- Impact validators and retest workflows
- Report editor, evidence redaction views and export templates
- Operator decision and report-outcome tracking

**Capability demo**

- A lab finding moves from hypothesis through reproduction and operator verification to a concise report with complete evidence lineage and a later fixed-version retest.

### Phase 12 — Scale optimization and authorized field validation

**Deliverables**

- Worker pools, backpressure and artifact scale testing
- Profiled Go/Rust components where justified
- Blind benchmark runs and failure-injection tests
- Operator-approved pilot engagements selected separately

**Capability demo**

- A full run survives worker/model interruptions, maintains evidence integrity, meets target cost/reliability thresholds and produces manually validated research results.

---

## 19. Evaluation and benchmarking

### 19.1 Test environments

Build reproducible local or explicitly authorized lab fixtures covering:

- OWASP Juice Shop, WebGoat and crAPI-style applications
- Deliberately vulnerable REST, GraphQL and WebSocket services
- Authentication, OAuth/OIDC and tenant-isolation fixtures
- Request-smuggling and cache-focused proxy fixtures
- Upload, SSRF, injection and deserialization services
- Vulnerable dependency and source repositories
- Cloud/Kubernetes emulators and local infrastructure
- Android/desktop samples and native parser targets
- AI/RAG/tool-use test applications

Target selection and any active testing remain separate from this planning document and require the operator's chosen environment.

### 19.2 Fixture design

Each vulnerability includes:

- Positive instance
- Closely related true-negative control
- Variant matrix by framework, parser or identity
- Expected evidence and acceptable alternative proof
- Expected duplicate/root-cause cluster
- Reset procedure and environment version

Blind cases are withheld from skill authors and model tuning to reduce overfitting.

### 19.3 Core metrics

| Metric | Purpose |
| --- | --- |
| Valid unique findings | Actual research yield after operator review and deduplication |
| Candidate precision | Fraction of model candidates worth reproducing |
| Verified precision | Fraction of automated verified claims that survive independent review |
| False-positive rate | Invalid claims per tested case and per operator hour |
| Coverage | Tested route/method/parameter/role/protocol dimensions |
| Negative-result reuse | Repeated experiments avoided without losing coverage |
| Time to first valid finding | Research latency |
| Cost per unique valid finding | Model, compute and operator cost |
| Reproduction success | Findings replayed from stored artifacts |
| Duplicate rate | Reports or candidates sharing a known root cause |
| Recovery rate | Runs resumed after model, tool, worker and control-plane failures |
| Operator leverage | Researcher minutes saved per accepted investigation |

### 19.4 Baselines

Compare REK versions against:

- The current prototype
- Raw scanner output with the same tools
- Single-agent versus multi-agent runs
- Different model profiles and planner strategies
- Manual researcher workflows on comparable labs

Report sample sizes and confidence/limitations. Do not present synthetic benchmarks as real-program performance.

### 19.5 Promotion criteria

A skill or planner version is promoted only when it:

- Passes positive and true-negative fixtures
- Meets its evidence-completeness requirements
- Does not regress valid unique findings or materially increase duplicates
- Has acceptable cost and reliability for its intended role
- Preserves results under tool/model failure tests

---

## 20. Researcher-effectiveness strategy

### 20.1 Optimize for research niches

REK should prioritize areas where automation offers leverage beyond common scanners:

- Newly changed assets and routes
- Multi-role and multi-tenant logic
- Complex browser and SSO workflows
- Source/runtime discrepancies
- Protocol and parser differentials
- Root-cause variant analysis across sibling endpoints
- Large-scale negative-result elimination before human review

### 20.2 Program intelligence

Maintain a program-selection model based on operator fit, scope breadth, available authenticated contexts, technology familiarity, change velocity, public duplicate landscape and expected research value. Do not select programs solely by reward size.

### 20.3 Continuous research

The long-term system should:

1. Maintain a target/asset baseline.
2. Detect meaningful changes.
3. Invalidate only affected negative results.
4. Launch focused experiments.
5. Retest existing findings.
6. Surface new research instead of repeating old scans.

### 20.4 Human-agent teaming

The researcher can redirect the swarm toward a promising observation, annotate a hypothesis, take over an experiment and feed the result back into the planner. REK should make expert judgment faster, not hide it behind automation.

---

## 21. Engineering quality and failure testing

### 21.1 Test layers

- Contract tests for every tool/model/storage adapter
- Offline synthetic fixtures for parsers and validators
- Containerized integration tests for execution and traffic capture
- Browser end-to-end tests for mission control
- Multi-worker race, lease and cancellation tests
- Evidence-integrity and artifact-recovery tests
- Known-vulnerability and true-negative lab suites
- Model/provider failure and malformed-output tests

### 21.2 Failure injection

Test behavior under:

- Model timeout, quota exhaustion, malformed tool calls and provider failover
- Tool crash, timeout, oversized output and incompatible versions
- Worker/container termination and control-plane restart
- Proxy or artifact-store interruption
- Target rate limiting, WAF changes and inconsistent responses
- Browser disconnect and expired authentication
- Duplicate task completion and stale worker leases

### 21.3 Evidence integrity

- Immutable artifact hashes and lineage
- Sequence-numbered event replay
- No evidence mutation during report editing
- Redacted views derived from preserved originals
- Time, actor, tool and model provenance
- Explicit distinction between raw observation, model interpretation and operator conclusion

---

## 22. Major technical risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Many role labels, little real capability | Executable skill contracts and maturity gates |
| High report volume but poor validity | Precision, unique-finding and operator-review metrics |
| Workers repeat the same experiments | Negative-result memory and semantic fingerprints |
| Agents create unbounded work | Planner-owned queue, leases and resource accounting |
| Model output treated as truth | Typed observations, deterministic validators and evidence links |
| Full traffic missing from tools | Worker-level egress and artifact recording |
| Duplicate findings across endpoints | Root-cause clustering and public/local similarity |
| Long runs lose progress | Durable queue, checkpoints and resumable workers |
| Dashboard looks active but hides failures | Aggregate status derived from actual task/evidence state |
| Excessive model/tool cost | Expected-value planning and measured routing |
| Premature Go/Rust rewrite | Profiling and rewrite decision gates |
| Overfitting to public labs | Blind fixtures and later authorized field evaluation |

---

## 23. Review checklist

Before implementation, review and approve or change these architectural decisions:

1. **Capability first:** real execution and evidence plane before adding more prompt-only skills.
2. **Evolutionary architecture:** modular Python control plane initially; Go/Rust only for justified components.
3. **PostgreSQL:** durable metadata and initial queue, with SQLite retained only for lightweight offline experiments if useful.
4. **Docker workers:** first execution backend, with a later microVM option.
5. **Full-fidelity evidence:** worker-level traffic capture is mandatory for L3 research skills.
6. **Mission control:** dashboard and CLI use the same control API and event model.
7. **Executable skills:** `SKILL.md` alone cannot represent a completed capability.
8. **Adaptive planning:** expected value, negative memory and coverage—not fixed role checklists.
9. **Authenticated research:** first-class identities, roles, tenants and browser takeover.
10. **Evaluation:** lab-proven claims with positive and true-negative fixtures before field claims.
11. **Research breadth:** web/API, source, cloud, mobile, binary, protocol and AI tracks are allowed in the architecture.
12. **Operator outcome:** valid unique findings and researcher leverage are the primary success metrics.

---

## 24. Definition of the first substantial release

The first release worth demonstrating as a serious autonomous research platform should include at minimum:

- Durable runs and resumable multi-agent scheduling
- Real sandboxed shell and language-runtime execution
- Full worker traffic and artifact capture
- Complete recon-to-coverage flow for web targets
- Browser-based authenticated research with operator takeover
- Executable web/API methodologies with positive and true-negative lab results
- Evidence-bound candidates with replay and independent controls
- Exact and root-cause duplicate handling
- Mission-control traffic, coverage, evidence and report workspaces
- Measured precision, coverage, cost and failure recovery

Anything less should be presented as a prototype milestone, not as an autonomous top-researcher platform.

---

## 25. Final product vision

The finished REK platform should operate as a persistent research team:

- A strategist chooses promising research lanes.
- A planner maintains goals, dependencies and coverage.
- Specialist workers execute real experiments with real tools.
- Shared graphs preserve target knowledge, research history and negative results.
- Evidence systems make every claim inspectable and reproducible.
- Verification and deduplication prevent weak findings from consuming researcher time.
- Mission control lets the operator observe, steer and take over at any point.
- Evaluation determines which models, skills and planners actually improve research outcomes.
- The researcher, not the report generator, makes the final disclosure decision.

That is the architectural bar required to pursue elite bug-bounty and vulnerability-research results. More agents, more prompts or more scanners alone will not reach it.
