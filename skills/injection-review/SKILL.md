---
name: injection-review
description: Assess SQL, template, command and XML injection signals with bounded non-destructive checks.
phase: testing
---
Preconditions: injection testing is allowed by the program and the exact parameter is in scope.

Procedure:
1. Establish a normal response baseline and record parameter, content type and server behavior.
2. Use the smallest syntax variation needed to identify inconsistent parsing or a differential response. Do not use destructive, sleep-based, stacked, file-reading or network-callback payloads in the default profile.
3. Distinguish reflection, error text and a reproducible behavioral difference. None automatically proves exploitability.
4. Record a candidate only with exact baseline and variant evidence, a clear hypothesis, and bounded impact.
5. Stop after confirmation. No database enumeration, command execution, file access, data extraction or automated exploitation.

If safe confirmation is not possible, leave the item unverified and request operator review.
