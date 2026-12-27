---
name: android-surface
description: Deterministic static attack-surface extraction for an operator-supplied Android APK.
phase: mapping
---
Preconditions: the APK was supplied by the operator and the app's backend is in scope.

Procedure:
1. Record the package name and APK hash.
2. Extract exported components from the manifest: activities, services, receivers, providers, plus declared permissions and deep-link intent filters.
3. Harvest embedded endpoints, hosts, and API base URLs from resources and code; keep only in-scope hosts for later testing.
4. Flag secrets-shaped strings (keys, tokens) for secrets triage; quote exact strings as evidence.
5. Hand the discovered in-scope API surface to api-recon / api-security.

Static extraction only. Device interaction (launching activities, deep links) requires an operator-approved device/emulator plan and is out of scope for the autonomous profile.
