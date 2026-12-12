# Day 05 — BOLA / IDOR

> **Status:** ⏳ Not started
> **Target:** vuln-bank (local Docker, http://localhost:5000) · see [../targets/vuln-bank.md](../targets/vuln-bank.md)

**Goal:** Access other users' data via object IDs: /transactions/<acct>, virtual-cards, bill-payment history.

---

*This writeup will follow [../WRITEUP_TEMPLATE.md](../WRITEUP_TEMPLATE.md): objective, scope,
methodology (including failed attempts), evidence, finding with CVSS + CWE/OWASP mapping,
root cause, remediation, defender's view, script, and lessons learned.*
