"""Curated offline reference index. No network fetching or automatic execution."""
import argparse
import json

REFERENCES = (
    {"title":"HackerOne Code of Conduct","url":"https://www.hackerone.com/policies/code-of-conduct","topics":"authorization scope responsible disclosure reporting","note":"Review current program-specific rules and the platform conduct policy."},
    {"title":"Bugcrowd Code of Conduct","url":"https://www.bugcrowd.com/resources/hacker-resources/code-of-conduct/","topics":"authorization scope responsible disclosure reporting","note":"Review the specific engagement policy before any human-directed assessment."},
    {"title":"OWASP Secrets Management Cheat Sheet","url":"https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html","topics":"credentials secrets storage remediation","note":"Defensive guidance for managing secret material and reducing disclosure risk."},
    {"title":"OWASP Logging Cheat Sheet","url":"https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html","topics":"logging audit privacy remediation","note":"Defensive guidance for application event records and handling sensitive data."},
    {"title":"NIST Secure Software Development Framework","url":"https://csrc.nist.gov/pubs/sp/800/218/final","topics":"secure development remediation verification","note":"Secure software development practices and verification responsibilities."}
)

def local_references(query=""):
    terms=query.casefold().split()
    return [dict(ref) for ref in REFERENCES if all(term in " ".join(ref.values()).casefold() for term in terms)]

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("query",nargs="?",default="")
    a=p.parse_args()
    print(json.dumps(local_references(a.query),indent=2))
