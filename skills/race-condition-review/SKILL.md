---
name: race-condition-review
description: Assess race-condition and TOCTOU flaws with a bounded concurrent request window.
phase: testing
---
Preconditions: the endpoint is in scope and active testing is authorized. Prefer idempotent reads; state-changing methods need approval.

Procedure:
1. Identify operations that assume serial execution: one-time coupons, balance/limit checks, invite/redeem, idempotency keys.
2. Establish the single-request baseline and the intended limit.
3. Use the `race_probe` tool to fire identical requests in a tight window; divergent status codes or bodies signal a race.
4. Reproduce the divergence and confirm the actual state change (e.g. a limit exceeded) with captured evidence.
5. Record a candidate only when the state effect is demonstrated, not merely when outcomes differ.

Never run destructive races against shared or production state without an explicit operator plan. Keep the window bounded.
