---
name: electron-fuses
description: Offline, read-only check of an Electron app's fuse configuration and ASAR integrity header.
phase: testing
---
Preconditions: the Electron binary was supplied by the operator. Analysis is offline and read-only.

Procedure:
1. Run `scripts/electron_fuses.py <path-to-binary>` to decode the fuse wire and ASAR header.
2. Review dangerous states: `RunAsNode` enabled, `EnableNodeCliInspectArguments` enabled, `OnlyLoadAppFromAsar` disabled, ASAR integrity disabled.
3. Correlate with the app's threat model: enabled node integration plus loadable external app code is a local code-execution risk.
4. Record each fuse state as evidence with its security implication.

Static decode only; do not run the application. Report concrete impact, not merely non-default fuses.

Helper: `python3 skills/electron-fuses/scripts/electron_fuses.py <binary>`
