---
name: cloud-exposure-review
description: Identify public cloud and Kubernetes exposure without accessing customer data or changing configuration.
phase: testing
---
Goal: identify observable public exposure of resources already determined to be in scope.

Procedure:
1. Record resource identifiers and ownership evidence from authorized observations.
2. Use read-only metadata requests to distinguish public, authenticated and inaccessible responses.
3. Do not list buckets, download objects, enumerate secrets, query cluster workloads or assume a provider is in scope because it is linked.
4. Record a candidate only with a minimal response showing the exposure and its ownership boundary.
5. Treat provider-managed third-party domains as out of scope unless the program explicitly includes the customer's resource.

No credential use, IAM changes, role assumption, resource creation, secret access, or data retrieval is permitted in the autonomous profile.
