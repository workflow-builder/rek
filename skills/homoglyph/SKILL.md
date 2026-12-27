---
name: homoglyph
description: Deterministic homoglyph/Unicode-normalization test vectors for authorized input-validation testing.
phase: testing
---
Preconditions: authorized testing of input validation, WAF/proxy normalization, or account/identifier handling, on an in-scope target.

Procedure:
1. Generate confusable/homoglyph variants of a target token with `scripts/homoglyph.py` (e.g. an allowlisted host, a username, a keyword).
2. Submit each variant through the normal feature and compare handling against the canonical form.
3. Look for normalization mismatches: a variant that is treated as equal where it should not be, or bypasses a denylist/allowlist.
4. Capture request/response pairs showing the mismatch; state the concrete impact (filter bypass, account confusion, SSO/email spoofing).

Use only benign markers and in-scope values. Do not register look-alike domains or target real third-party accounts.

Helper: `python3 skills/homoglyph/scripts/homoglyph.py <text>`
