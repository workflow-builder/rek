---
name: source-code-review
description: Polyglot source-assisted review for Python, JavaScript, Java, Go, Rust, PHP, Ruby, C#, C and C++.
phase: analysis
---
Goal: trace reachable security boundaries in operator-supplied source and connect them to runtime evidence.

Procedure:
1. Identify language, framework, entry points, authentication middleware, data stores and external calls before selecting checks.
2. Trace untrusted sources to sensitive sinks: SQL/commands, templates, filesystem, deserialization, HTTP clients, authorization and cryptography.
3. Use language-appropriate local analyzers when installed, but review reachability and sanitization rather than forwarding scanner output as a finding.
4. For Go and Rust, check concurrency and FFI/unsafe boundaries where relevant; for memory-unsafe native code, prioritize parser and length handling.
5. Record file, function and line references as facts. A code pattern without reachability is not a confirmed vulnerability.
6. Correlate with scoped runtime observations where possible and keep source snippets free of credentials.

Do not execute unknown build scripts, dependency install hooks, repository hooks or untrusted binaries during autonomous review.
