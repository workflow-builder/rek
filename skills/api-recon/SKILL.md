---
name: api-recon
description: Discover and normalize documented REST, GraphQL, WebSocket and SSE attack surface.
phase: recon
---
Goal: map API endpoints and their expected inputs using observed documentation and application content.

Procedure:
1. Review observed HTML, JavaScript, OpenAPI, GraphQL and WebSocket references already linked to the assigned app.
2. Fetch only scoped documentation URLs that were observed or explicitly supplied. Avoid speculative high-volume enumeration.
3. Record each endpoint, method, parameter, content type and authentication requirement as an asset or fact.
4. Separate documented behavior from inference. Capture an evidence ID whenever a response supports a claim.
5. Identify object identifiers and trust boundaries for later access-control review, but do not access another user's data.
6. Hand off unexplained responses and missing authenticated coverage as explicit limitations.

Stop at subscription-introspection restrictions, third-party hosts, unsafe methods in turbo, or unclear authorization rules.
