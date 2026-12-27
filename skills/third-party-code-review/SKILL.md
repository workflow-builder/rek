---
name: third-party-code-review
description: Mandatory vetting before running any third-party code (public PoCs, gists, packages, piped installers).
phase: general
---
Trigger: before executing, importing, or sandbox-running any code you did not write — public exploits/PoCs, GitHub raw files, gists, cloned repos, pip/npm/go packages, or `curl | sh` installers.

Procedure:
1. Read the whole artifact before running anything. Never pipe a remote script straight to a shell.
2. Look for outbound network calls, credential/file access, obfuscation, destructive commands, and hidden second stages.
3. Confirm it targets only in-scope systems and performs no action beyond what the task authorizes.
4. Run only inside the network-isolated offline sandbox (`run_offline_script`), never on the host, and only after review.
5. Record what the code does and why it was trusted, with provenance (source URL, hash).

If the artifact cannot be fully understood, do not run it. Record a coverage gap instead.
