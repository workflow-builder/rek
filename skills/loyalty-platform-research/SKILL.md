---
name: loyalty-platform-research
description: Research methodology for loyalty, points/miles, and ancillary-commerce platforms (token minting boundaries, LP/tenant IDs, SSO/MV exchanges, backend path composition, and cross-program trust).
---

# Loyalty Platform Research Methodology

Use this methodology when investigating loyalty wallet, points/miles purchase-transfer, or ancillary travel reward applications. Every step must stay within approved scope, program rate limits, and read-only/non-destructive rules. Never use leaked credentials, never access another person's account or PII, and never trigger purchases, transfers, opt-ins, or emails to real users.

## 1. Map the token and identity model first
- Identify what each token/identifier represents: session JWT, member-validation (`mv` / `memberValidation`) reference, `authenticationCode` (online vs offline), `SID`/`sourceID` (partner application identity with per-method permissions), loyalty program ID (`lpId` — UUID or numeric), wallet client ID (`clientId`) and wallet program ID (`wpId`), and `CID` (encrypted partner configuration identifier).
- Build a token-flow graph from JavaScript source maps and `src/api/*` clients:
  - Which endpoint mints or exchanges tokens, with what inputs?
  - Is a token bound to the identity that requested it, the `lpId`/`clientId` it was minted for, or the `sourceID`/`SID` that requested it?
  - Are tokens from a weaker flow accepted by endpoints intended for stronger authentication? (Test only with tokens belonging to an operator-owned test account, or verify unauthenticated rejection boundaries without forging real user sessions.)

## 2. Check token-minting and validation endpoints for confused-deputy behavior
- Endpoints that convert partial identifiers (`accountNumber` + `lastName`, `identifyingFactors`, recipient details) into authorization artifacts are high-value review targets.
- Verify whether rate limits, CAPTCHA, device binding, or `authConfigToken` scope are enforced server-side, and whether returned `memberValidation` URLs or auth codes are scoped to the calling application.
- Use only clearly synthetic nonexistent identifiers to observe error contracts; stop immediately if any real customer record appears and do not retrieve additional records.

## 3. Investigate server-side URL/path composition
- When a request body or path value (`lpId`, `wpId`, `clientId`, `redirectUrl`, `partnerRedirectURL`, `callback`, `targetURL`) is interpolated into a backend URL path or query:
  - Look for evidence of path/query parsing (`?` or `#` fragment truncation, encoded slashes `%2F`, `..` segments, semicolon matrix parameters `;`).
  - Test normalization differentials first against non-PII metadata endpoints (e.g., public program list/config/schema) rather than customer order/profile routes.
  - Remember loyalty-platform Java backends often return HTTP 200 with `{"exception": {...}}` or `{"errors": [...]}` — HTTP 200 alone is NOT a bypass.

## 4. Cross-tenant / cross-program isolation
- Swap public `clientId`/`wpId`/`lpId` values observed from public configs between sibling tenants on the same codebase.
- Distinguish intended public marketing/config data from tenant-private data (internal endpoints, unpublished credentials, non-public feature flags, partner signing keys). Public `clientId` or public `SID` in JavaScript is not a secret by itself.

## 5. Client-side trust and redirect handling
- Trace `window.location.assign`, `location.href`, `window.open`, `<meta http-equiv="refresh">` and `FormattedHTMLMessage` sinks back to URL query parameters (`partnerRedirectUrls` base64 JSON, `ref`, `next`, `returnUrl`) or unauthenticated API fields.
- Check CSP (`script-src`, `base-uri`, `navigate-to`) before claiming XSS impact. Publicly downloadable source maps are only a means of analysis, not a reportable vulnerability without sensitive impact.

## 6. Evidence standard
- A candidate requires an exact request/response exchange, a control request that behaves differently (baseline path returns 401/403 or rejects destination while variant succeeds/redirects), and independent replay.
- Advisory (CVE) matches from version strings are leads only until the vulnerable function/sink is proven reachable and exploitable in context.
