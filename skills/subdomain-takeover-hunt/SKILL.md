---
name: subdomain-takeover-hunt
description: Review scoped dangling DNS records and service fingerprints for takeover candidates.
phase: testing
---
Goal: identify takeover-prone records only for subdomains explicitly allowed by the program.

Procedure:
1. Start from observed, scoped subdomain assets. Do not assume every subdomain of a supplied root is authorized.
2. For a root-domain task, `ct_subdomains` can supply passive candidates from the fixed public CT provider. Other installed enumeration tools require human approval through `bash`; never substitute an arbitrary data-source URL.
3. Resolve scoped candidates with `dns_lookup`. Record CNAME aliases, addresses and evidence IDs as facts.
4. A candidate requires both a dangling record and a service-specific unclaimed-resource fingerprint. A third-party CNAME alone is not enough.
5. Probe only the scoped hostname. Do not request the third-party provider URL or attempt to claim/register the resource.
6. Record a candidate with exact DNS and HTTP evidence, ownership limitations, and a non-destructive reproduction path.
7. Stop before account creation or resource claiming; the operator must review program rules and verify safely.
