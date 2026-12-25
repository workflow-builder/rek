---
name: web-app-mapping
description: Map routes, forms, parameters, technologies and trust boundaries of an authorized web application.
phase: recon
---
Goal: create a useful map of the assigned application before selecting vulnerability tests.

Procedure:
1. Fetch the assigned root with `http_probe`; retain its evidence ID and record the app asset.
2. Extract same-origin links, forms, script sources, API-looking paths and authentication entry points from observed content.
3. Request only scoped, same-origin resources. Record endpoints with `add_asset` and observations with `record_fact`.
4. Note methods, parameter names, content types and whether an authenticated context is required. Do not guess successful behavior from status alone.
5. Identify redirects and cross-origin dependencies without automatically requesting them.
6. Record coverage limitations when browser crawling or an approved authenticated session is unavailable.

Do not run recursive high-volume crawling, brute-force paths, submit forms automatically, or bypass anti-automation controls.
