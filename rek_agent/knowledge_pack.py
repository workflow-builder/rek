"""Offline security knowledge pack: weakness taxonomy and validation guidance.

A small, attributed, offline reference the planner and workers can query without
any network call (mirrors ARTEX's knowledgeLookup / cveLookup, minus the live
NVD dependency). Each entry maps a weakness class to its CWE, a one-line summary,
how to prove it with captured evidence, and authoritative references. This is
guidance only: it never asserts a finding and claims nothing about a live target.
"""
from __future__ import annotations

PACK = {
    "idor": {
        "cwe": "CWE-639",
        "aka": ["bola", "broken object level authorization", "access control"],
        "summary": "A direct object reference is served to an identity that should not own it.",
        "validate": "Two operator-owned identities; owner reads private content, the other must not. Capture both responses.",
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"],
    },
    "sqli": {
        "cwe": "CWE-89",
        "aka": ["sql injection", "sql error", "blind sqli"],
        "summary": "Untrusted input alters a SQL query's structure.",
        "validate": "Differential: error signature or boolean/timing delta versus a benign control. Never exfiltrate data.",
        "references": ["https://owasp.org/www-community/attacks/SQL_Injection"],
    },
    "xss": {
        "cwe": "CWE-79",
        "aka": ["reflected xss", "stored xss", "dom xss", "cross-site scripting"],
        "summary": "Untrusted input is rendered as active markup/script in a response.",
        "validate": "Inject a harmless unique canary, confirm it is reflected unescaped in an executable context.",
        "references": ["https://owasp.org/www-community/attacks/xss/"],
    },
    "ssrf": {
        "cwe": "CWE-918",
        "aka": ["server-side request forgery"],
        "summary": "The server can be induced to make requests to an attacker-chosen destination.",
        "validate": "Use the built-in OOB listener token; confirm a server-initiated callback, not a client redirect.",
        "references": ["https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"],
    },
    "xxe": {
        "cwe": "CWE-611",
        "aka": ["xml external entity"],
        "summary": "An XML parser resolves external entities supplied by the attacker.",
        "validate": "An OOB callback token in an external entity proves outbound resolution. Do not read local files.",
        "references": ["https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing"],
    },
    "open_redirect": {
        "cwe": "CWE-601",
        "aka": ["redirect", "open redirection"],
        "summary": "A redirect target is taken from untrusted input without validation.",
        "validate": "Confirm a 3xx Location (or client redirect) to an external, attacker-chosen host.",
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
    },
    "cors": {
        "cwe": "CWE-942",
        "aka": ["cross-origin", "cors misconfiguration"],
        "summary": "Overly permissive CORS reflects an arbitrary origin with credentials.",
        "validate": "Confirm Access-Control-Allow-Origin reflects an attacker origin alongside Allow-Credentials: true.",
        "references": ["https://portswigger.net/web-security/cors"],
    },
    "ssti": {
        "cwe": "CWE-1336",
        "aka": ["template injection", "server-side template injection"],
        "summary": "Untrusted input is evaluated by a server-side template engine.",
        "validate": "A benign arithmetic marker that renders evaluated (not echoed) indicates evaluation. No OS access.",
        "references": ["https://portswigger.net/web-security/server-side-template-injection"],
    },
    "race_condition": {
        "cwe": "CWE-362",
        "aka": ["race", "toctou", "double spend"],
        "summary": "Concurrent requests bypass a check that assumes serial execution.",
        "validate": "Fire identical requests in a tight window; divergent outcomes imply a race. Reproduce the state change.",
        "references": ["https://portswigger.net/web-security/race-conditions"],
    },
    "request_smuggling": {
        "cwe": "CWE-444",
        "aka": ["http desync", "smuggling"],
        "summary": "Front-end and back-end disagree on request boundaries.",
        "validate": "Loopback-only in REK: confirm the ephemeral socket accepts a desynced pair. Never target shared infra.",
        "references": ["https://portswigger.net/web-security/request-smuggling"],
    },
    "security_misconfiguration": {
        "cwe": "CWE-16",
        "aka": ["headers", "tls", "exposed files", "misconfiguration"],
        "summary": "Missing hardening, verbose errors, or exposed files/defaults.",
        "validate": "Observe the response and state concrete impact; a missing header is not a finding without one.",
        "references": ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
    },
    "secrets_exposure": {
        "cwe": "CWE-200",
        "aka": ["js secrets", "exposed credentials", "information exposure"],
        "summary": "Secrets, keys or internal endpoints exposed to the client.",
        "validate": "Quote the exact exposed string from captured JS/responses; confirm it is live, not a placeholder.",
        "references": ["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
    },
    "subdomain_takeover": {
        "cwe": "CWE-350",
        "aka": ["takeover", "dangling dns"],
        "summary": "A DNS record points to a decommissioned, claimable service.",
        "validate": "Confirm the dangling CNAME and the service's unclaimed fingerprint. Do not serve content without approval.",
        "references": ["https://github.com/EdOverflow/can-i-take-over-xyz"],
    },
    "file_upload": {
        "cwe": "CWE-434",
        "aka": ["upload", "unrestricted upload"],
        "summary": "Upload validation can be bypassed to store dangerous content.",
        "validate": "Inert, operator-owned test files only; confirm acceptance and the stored path's exposure.",
        "references": ["https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"],
    },
}


def lookup(query: str, limit: int = 5) -> dict:
    q = (query or "").strip().lower()
    if not q:
        return {"query": query, "matches": [], "note": "Provide a weakness name, CWE id or keyword."}
    scored = []
    for key, entry in PACK.items():
        hay = " ".join([key, entry["cwe"].lower(), entry["summary"].lower(), " ".join(entry["aka"])])
        score = 0
        if q == key or q == entry["cwe"].lower():
            score = 100
        elif q in entry["aka"]:
            score = 80
        elif q in hay:
            score = 50
        elif any(term in hay for term in q.split()):
            score = 20
        if score:
            scored.append((score, key, entry))
    scored.sort(key=lambda item: item[0], reverse=True)
    matches = [
        {"class": key, "cwe": entry["cwe"], "summary": entry["summary"],
         "validate": entry["validate"], "references": entry["references"]}
        for _, key, entry in scored[:max(1, min(int(limit), 13))]
    ]
    return {"query": query, "matches": matches, "classes_available": sorted(PACK)}
