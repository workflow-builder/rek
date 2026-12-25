---
name: security-misconfiguration
description: Review headers, TLS, exposed files and framework defaults with explicit impact analysis.
phase: testing
---
Goal: identify security-relevant configuration gaps without turning every scanner observation into a vulnerability.

Procedure:
1. Capture baseline responses and technology evidence from scoped applications.
2. Review transport headers, cookie attributes, CORS policy, caching of sensitive responses, debug output and accidentally exposed public files.
3. Check only observed or well-motivated paths; avoid content-discovery floods.
4. Explain the concrete prerequisite and impact of each issue. Missing hardening headers alone are generally observations, not candidates.
5. Record exact evidence and mark informational items accurately. Do not inflate severity to improve queue volume.

Do not access backups, credentials or sensitive files merely because their names appear in a wordlist.
