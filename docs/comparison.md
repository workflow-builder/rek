# REK and ARTEX

**REK does not provide full ARTEX parity.** This is a source and documentation review for defenders deciding what to put in a maintenance workflow. It covers the original ARTEX project described by Microsoft and CERT-EU. Community forks can differ. No live penetration tests or head-to-head effectiveness trials were performed.

Microsoft describes ARTEX as an autonomous penetration-testing platform that uses multiple models or agents to coordinate work. CERT-EU reports abuse in real campaigns and cautions about relying on model instructions as safeguards. [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) · [CERT-EU](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex)

## What the distinction means for maintainers

| Question | REK in this checkout | Limit for a defender |
| --- | --- | --- |
| What makes decisions? | The original toolkit has playbooks, an LLM assistant and limited job supervision. The new defend command uses deterministic rules for existing tickets. | Its results cannot establish parity with a general autonomous testing platform. |
| What counts as evidence? | Revision-bound check records, explicit job references, owner statements and linked advisory metadata. | These records do not demonstrate that a vulnerability has been reproduced or fixed. |
| What happens when evidence changes? | Recompute priorities, reopen issues, flag conflicting outcomes, and keep prior decisions in SQLite. | SQLite is local and editable. It cannot establish independent provenance. |
| What can leave the project? | Defend works locally by default. Explicit refresh requests send public GHSA identifiers to GitHub. | Other REK commands and model integrations have separate behavior. Do not extend this data-flow claim to them. |
| What stands between a report and a release? | An owner-name match and recorded checks. Defend can place additional holds for uncertain publisher guidance. | The workflow lacks authenticated owner approval, independently verified build artifacts and protected audit storage. |

The comparison supports a limited decision. REK can pilot maintainer triage on previously reported issues. It should not authorize production releases by itself. Prioritize authenticated decisions and trusted build provenance before relying on it as an organizational control.

The [pilot criteria](plan.md) measure next-action agreement, review time and unsupported closures. The [offline benchmark](../tests/benchmark_defend.py) measures queue processing only. Neither metric measures discovery performance.
