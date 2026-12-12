# Day 02 — SQL Injection -> Auth Bypass

> **Status:** ⏳ Not started
> **Target:** vuln-bank (local Docker, http://localhost:5000) · see [../targets/vuln-bank.md](../targets/vuln-bank.md)

**Goal:** Manual SQLi on /login, then confirm with sqlmap. Review plaintext password storage and error-based disclosure.

---

*This writeup will follow [../WRITEUP_TEMPLATE.md](../WRITEUP_TEMPLATE.md): objective, scope,
methodology (including failed attempts), evidence, finding with CVSS + CWE/OWASP mapping,
root cause, remediation, defender's view, script, and lessons learned.*
