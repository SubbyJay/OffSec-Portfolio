# Day 10 — XSS & CSRF

> **Status:** ⏳ Not started
> **Target:** vuln-bank — hosted `https://vulnbank.org` (local Docker reserved for destructive tests) · see [../targets/vuln-bank.md](../targets/vuln-bank.md)

**Goal:** Stored XSS via bio/username/transaction description; CSRF on state-changing actions.

---

*This writeup will follow [../WRITEUP_TEMPLATE.md](../WRITEUP_TEMPLATE.md): objective, scope,
methodology (including failed attempts), evidence, finding with CVSS + CWE/OWASP mapping,
root cause, remediation, defender's view, script, and lessons learned.*
