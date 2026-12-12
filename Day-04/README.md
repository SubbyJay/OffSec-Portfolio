# Day 04 — JWT & Session Flaws

> **Status:** ⏳ Not started
> **Target:** vuln-bank (local Docker, http://localhost:5000) · see [../targets/vuln-bank.md](../targets/vuln-bank.md)

**Goal:** Analyse the JWT (weak secret, alg), test missing expiry / no server-side invalidation, token in localStorage.

---

*This writeup will follow [../WRITEUP_TEMPLATE.md](../WRITEUP_TEMPLATE.md): objective, scope,
methodology (including failed attempts), evidence, finding with CVSS + CWE/OWASP mapping,
root cause, remediation, defender's view, script, and lessons learned.*
