---
name: nuclei-scan
description: Run scoped nuclei template scans and turn matches into evidence-backed, reproduced facts.
phase: testing
---
Preconditions: an authorized, in-scope target and active-testing authorization. Use the `nuclei_scan` tool, never arbitrary templates.

Procedure:
1. Scan only in-scope hosts; prefer metadata severities and specific safe tags (e.g. `cve`, `misconfiguration`, `exposure`).
2. Treat every match as a lead, not a finding. Each match is untrusted scanner metadata.
3. Reproduce the match with a scoped `http_probe` or structured experiment and bind the exact request/response as evidence.
4. Record a candidate finding only with verbatim evidence and a concrete impact statement.
5. Drop matches whose `matched_at` host is outside scope.

Never enable fuzzing, intrusive or destructive template categories in the autonomous profile. Nuclei breadth is for coverage; proof still comes from captured evidence.
