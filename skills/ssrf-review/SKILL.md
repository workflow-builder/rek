---
name: ssrf-review
description: Assess server-side request forgery using an approved callback and no internal service access.
phase: testing
---
Preconditions: SSRF testing and an operator-controlled callback endpoint are explicitly allowed.

Procedure:
1. Identify URL-fetching features and establish their normal behavior.
2. Use only the operator-approved callback URL and a unique, non-sensitive marker.
3. Record the submitted request and callback metadata as a correlated evidence pair.
4. Distinguish client-side redirects, remote includes and actual server-initiated requests.
5. Stop once the server-initiated request is established.

Never request cloud metadata, loopback, private network services, third-party systems, or sensitive response content in the autonomous profile. Expanded validation requires a separate operator-approved plan.
