---
name: auth-session-review
description: Review authentication and session boundaries without password attacks or control bypass.
phase: testing
---
Goal: identify observable authentication and session weaknesses using operator-supplied test accounts.

Procedure:
1. Map login, logout, recovery, MFA and session-cookie behavior from observed application flows.
2. Review cookie flags, session rotation, logout invalidation and explicit state transitions using owned accounts only.
3. Check OAuth/OIDC/SAML parameters only when documentation and program rules permit it; never target a third-party identity provider.
4. Record missing controls as observations until a concrete security consequence is demonstrated.
5. Preserve exact request/response evidence while redacting session values and secrets from report text.

Prohibited in the autonomous profile: password spraying, credential stuffing, brute force, OTP guessing, CAPTCHA bypass, token theft, or use of recovered credentials.
