---
name: access-control-review
description: Review IDOR, BOLA and privilege-boundary enforcement using only operator-owned test identities.
phase: testing
---
Preconditions: the program permits the test and the operator has supplied at least two authorized test identities or explicitly owned objects.

Procedure:
1. Map object identifiers and required roles from documented requests. Record the current identity and ownership assumptions.
2. Compare only objects belonging to the supplied test identities. Use the minimum request needed to observe authorization behavior.
3. Check read and state-changing operations separately. Turbo permits only read-only requests; all other operations require approval.
4. Distinguish public objects, predictable identifiers, and actual missing authorization.
5. Record a candidate only when the response demonstrates an unauthorized result, with both requests or a clear control comparison as evidence.
6. Do not enumerate real users, access real customer records, modify shared state, or claim impact beyond the owned test objects.

If two test identities are unavailable, record an authorization-coverage gap rather than guessing.
