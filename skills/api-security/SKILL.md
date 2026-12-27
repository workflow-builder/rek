---
name: api-security
description: Authorized testing of REST, GraphQL, WebSocket and SOAP APIs beyond recon: authn, authz, object and function-level access.
phase: testing
---
Preconditions: the API is in scope, at least two operator-owned identities exist for authorization tests, and active testing is authorized.

Procedure:
1. Establish normal behavior per endpoint and per identity before any manipulation.
2. Object-level (BOLA/IDOR): use the `auth_matrix` tool across identities on object routes; a candidate is a cross-identity read of private content.
3. Function-level (BFLA): confirm a lower-privilege identity can invoke a privileged operation; capture both responses.
4. Authentication: test token scope, expiry and audience handling with operator-owned tokens only. No credential attacks.
5. GraphQL: enumerate the schema via introspection where enabled; test field-level authorization and aliased/batched abuse read-only.
6. Mass assignment and excessive data exposure: compare documented vs returned fields.

Never exfiltrate real user data, mutate production state, or use credentials you were not given. Prove authorization gaps with the minimum evidence.
