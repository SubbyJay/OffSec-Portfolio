# Day 03 — Weak Password Reset

> **Status:** ⏳ Not started
> **Target:** vuln-bank (local Docker, http://localhost:5000) · see [../targets/vuln-bank.md](../targets/vuln-bank.md)

**Goal:** Brute-force the 3-digit reset PIN across /api/v1..v3/reset-password; test username enumeration.

---

*This writeup will follow [../WRITEUP_TEMPLATE.md](../WRITEUP_TEMPLATE.md): objective, scope,
methodology (including failed attempts), evidence, finding with CVSS + CWE/OWASP mapping,
root cause, remediation, defender's view, script, and lessons learned.*
