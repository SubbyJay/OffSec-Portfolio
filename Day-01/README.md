# Day 01 — Environment Setup & Recon

> **Status:** ⏳ Not started
> **Target:** vuln-bank (local Docker, http://localhost:5000) · see [../targets/vuln-bank.md](../targets/vuln-bank.md)

**Goal:** Spin up vuln-bank in Docker, map endpoints, API docs and GraphQL schema. Inventory the attack surface and low-hanging info disclosure (/debug/users, /.env).

---

*This writeup will follow [../WRITEUP_TEMPLATE.md](../WRITEUP_TEMPLATE.md): objective, scope,
methodology (including failed attempts), evidence, finding with CVSS + CWE/OWASP mapping,
root cause, remediation, defender's view, script, and lessons learned.*
