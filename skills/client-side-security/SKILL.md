---
name: client-side-security
description: Review XSS, DOM flows, postMessage and browser trust boundaries with harmless canaries.
phase: testing
---
Goal: determine whether attacker-controlled data reaches a sensitive browser execution or navigation sink.

Procedure:
1. Map source-to-sink flows from observed JavaScript and DOM behavior. Prefer static evidence before active checks.
2. Use a unique, harmless string canary and the minimum browser interaction required.
3. For postMessage, inspect origin validation and message handling without sending sensitive data.
4. For redirects, use an operator-controlled benign destination only when explicitly in scope; otherwise stop at the observed validation flaw.
5. Record the source, sink, affected route and exact evidence. Reflection or a DOM string match alone is not a confirmed XSS.
6. Never steal cookies, capture tokens, simulate a victim with real data, or use a payload that performs account actions.
