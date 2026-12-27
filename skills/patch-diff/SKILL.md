---
name: patch-diff
description: Recover a vulnerability from a vendor fix: diff the patch, locate the changed check, and build a scoped proof.
phase: testing
---
Preconditions: an authorized target running the pre-patch version, or an operator-supplied before/after artifact pair, both in scope.

Procedure:
1. Obtain the fix (commit, advisory, or before/after binaries) and identify the precise code that changed.
2. Infer the vulnerable precondition the patch now guards (missing bound, auth check, canonicalization, type check).
3. Map the changed code to a reachable request path on the in-scope target.
4. Confirm the pre-patch behavior with captured evidence; use `knowledge_lookup` for the weakness class and proof method.
5. Record a candidate with the diff rationale and the reproduction request.

Do not weaponize beyond proof, and never test a target that is already patched or out of scope. Public PoCs must pass third-party-code-review before use.
