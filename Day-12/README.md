# Day 12 — Merchant Payment API

> **Status:** ⏳ Not started
> **Target:** vuln-bank — hosted `https://vulnbank.org` (local Docker reserved for destructive tests) · see [../targets/vuln-bank.md](../targets/vuln-bank.md)

**Goal:** Plaintext keys, replay/idempotency gaps, missing limits, SQLi in merchant/card lookups.

---

*This writeup will follow [../WRITEUP_TEMPLATE.md](../WRITEUP_TEMPLATE.md): objective, scope,
methodology (including failed attempts), evidence, finding with CVSS + CWE/OWASP mapping,
root cause, remediation, defender's view, script, and lessons learned.*
