---
name: finding-evidence
description: Audit candidate findings against captured observations and produce review-ready evidence gaps.
phase: verification
---
Goal: challenge candidate findings before an operator spends time reproducing them.

Procedure:
1. Use `list_findings` to obtain candidate IDs and `get_exchange` for referenced evidence IDs.
2. Confirm that the quoted evidence occurs verbatim in the cited response and relates to the correct scoped asset.
3. Distinguish a signature, an observation, and demonstrated security impact. A status code or reflection alone is rarely enough.
4. Look for alternate explanations, missing controls, duplicated candidates and untested assumptions.
5. Record review notes as facts. Do not change finding status; only the operator can verify or reject a finding.
6. A report-ready item needs asset, severity rationale, minimal reproduction steps, bounded impact, evidence ID, limitations, and remediation direction.

Never manufacture proof, retrieve real user data to strengthen impact, or treat model-generated text as evidence.
