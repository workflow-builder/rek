---
name: attack-surface-mapping
description: Build a scoped asset inventory and coverage baseline before vulnerability testing.
phase: recon
---
Goal: identify the applications and services that are explicitly inside the current task scope.

Procedure:
1. Record the operator-supplied root asset. Resolve only scoped hostnames and probe only scoped URLs.
2. For an authorized root domain, use `ct_subdomains` once for passive certificate-transparency candidates. Resolve each returned in-scope name with `dns_lookup` before recording it as an observed subdomain. Do not query CT for an exact host that is not a root-domain task.
3. Distinguish passive candidates from observed assets. Use `add_asset` for validated assets and parent IDs for containment.
4. Prefer already installed REK/passive inventory adapters. The general shell requires human approval; if an adapter is unavailable, record the coverage gap.
5. For each web application, record its canonical URL, status, title, and evidence ID. Do not follow an out-of-scope redirect.
6. Record third-party providers as facts, not as authorization to test those providers.
7. Finish with a concise coverage summary: tested, untested, blocked, and requiring operator review.

Stop conditions: no positive scope, repeated denial, ambiguous program rules, or a request to test third-party infrastructure.
