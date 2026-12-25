---
name: js-secrets-triage
description: Review client-side JavaScript for exposed secrets, endpoints and trust-boundary mistakes.
phase: analysis
---
Goal: surface sensitive material exposed in a scoped application's client-side JavaScript.

Procedure:
1. Probe the assigned app root with `http_probe`; record the app, technology observations and evidence ID.
2. Extract observed script URLs from the response. Fetch only same-origin or explicitly scoped scripts; record third-party URLs as untested dependencies.
3. Installed collectors may be used through `bash` only after human approval. If unavailable, record the coverage limitation.
4. Review script content for credential-shaped strings, internal hostnames, API routes, source maps and runtime configuration. Minified matches need context.
5. Record interesting same-origin endpoints with `add_asset` and observations with `record_fact`.
6. A secret exposure is a candidate only when the literal value and surrounding context are captured. Include its evidence ID and redact most of the value in report text.
7. Never use a key, validate it against a provider, exfiltrate it, or access a third-party account. Classify analytics IDs and public configuration separately from credentials.
