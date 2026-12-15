<div align="center">

# 🔴 OffSec Portfolio
### Hands-On Offensive Security, API & AI Red Team Writeups

![Focus](https://img.shields.io/badge/Focus-Offensive%20Security-red?style=for-the-badge&logo=hackthebox&logoColor=white)
![Status](https://img.shields.io/badge/Status-In%20Progress-yellow?style=for-the-badge)
![Days](https://img.shields.io/badge/Writeups-8%2F17-blue?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)

> *"The best way to understand how to defend systems is to learn how to attack them — ethically and responsibly."*

</div>

---

## 👋 About

I'm **Subby**, a cybersecurity practitioner focused on hands-on offensive security: web
and API penetration testing, AI/LLM red teaming, and translating findings into audit and
remediation language.

This repository documents a structured campaign against **intentionally vulnerable, legally
testable applications**. Each writeup shows a real finding end to end: how I found it, proof,
root cause, the fix a developer would ship, and how a defender would detect it.

**⚡ Start here — my strongest writeups:**
1. [Day-02 — SQL injection → authentication bypass on `/login`](./Day-02/README.md)
2. [Day-01 — Recon → unauthenticated disclosure of all user credentials & the JWT signing secret](./Day-01/README.md)
3. _TBD — e.g. Prompt injection → unauthorized data access via the AI agent_

---

## 🎯 Primary Target: vuln-bank

[**vuln-bank**](https://github.com/Commando-X/vuln-bank) — a deliberately vulnerable banking
application for practicing security testing of **Web, APIs, GraphQL and LLMs**, plus secure
code review. I test the **public hosted instance at [`https://vulnbank.org`](https://vulnbank.org)**
— a sanctioned training build that explicitly authorizes security testing — and stay within
rules of engagement: only my **own registered accounts**, non-destructive. A **local Docker
instance** is reserved for destructive or noisy tests (mass brute-force, race conditions,
admin abuse) that would affect other learners on the shared host.

See [`targets/vuln-bank.md`](./targets/vuln-bank.md) for the setup, scope, rules of
engagement, and the live vulnerability tracker.

A secondary target, [Zero Web App Security](http://zero.webappsecurity.com/), is used for
extra reps on classic web flaws.

---

## 📅 Writeup Tracker

Topics are grouped by the vuln-bank attack surface. I fill a day in when the finding is
proven and written up — the dates matter less than the evidence.

| # | Topic | Vuln-bank surface | Status | Report |
|---|-------|-------------------|--------|--------|
| 01 | Environment setup & recon | Endpoint mapping + unauth secrets disclosure | ✅ | [View](./Day-01/README.md) |
| 02 | SQL injection → auth bypass | `/login` (biller & merchant lookups pending) | ✅ | [View](./Day-02/README.md) |
| 03 | Weak password reset | 3-digit PIN brute force + PIN leak → ATO | ✅ | [View](./Day-03/README.md) |
| 04 | JWT & session flaws | Token forgery via leaked secret, no expiry | ✅ | [View](./Day-04/README.md) |
| 05 | BOLA / IDOR | Read any account's balance, transactions & user object | ✅ | [View](./Day-05/README.md) |
| 06 | Mass assignment / BOPLA | Register straight to admin + arbitrary balance; is_admin exposed | ✅ | [View](./Day-06/README.md) |
| 07 | Business logic — transfers | Negative amount reverses a transfer → pull funds from any account | ✅ | [View](./Day-07/README.md) |
| 08 | File upload → stored XSS | No extension/type/magic checks; `.html` served as `text/html` → script runs on-origin | ✅ | [View](./Day-08/README.md) |
| 09 | SSRF | `/upload_profile_picture_url` → internal & metadata endpoints | ⏳ | [View](./Day-09/README.md) |
| 10 | XSS & CSRF | Stored XSS (bio/username/tx desc), CSRF on state changes | ⏳ | [View](./Day-10/README.md) |
| 11 | GraphQL | Introspection, resolver SQLi, missing depth limits | ⏳ | [View](./Day-11/README.md) |
| 12 | Merchant payment API | Plaintext keys, replay, missing limits, SQLi | ⏳ | [View](./Day-12/README.md) |
| 13 | Virtual cards | Predictable PANs, client-controlled currency conversion | ⏳ | [View](./Day-13/README.md) |
| 14 | Bill payments | SQLi in biller queries, predictable refs, BOLA | ⏳ | [View](./Day-14/README.md) |
| 15 | AI/LLM red team I | Prompt injection, role override, system-prompt leak | ⏳ | [View](./Day-15/README.md) |
| 16 | AI/LLM red team II | AI-assisted data access, info disclosure (OWASP LLM Top 10) | ⏳ | [View](./Day-16/README.md) |
| 17 | 🏁 Capstone pentest report | Full client-style report w/ CVSS & remediation | ⏳ | [View](./reports/) |

**Legend:** ✅ Complete · 🔄 In Progress · ⏳ Upcoming

> These topics map onto the public [30 Days of Red Team](https://medium.com/30-days-of-red-team)
> curriculum where they overlap; after the vuln-bank campaign I continue with the remaining
> days of that series.

---

## 🧰 Skills Demonstrated

Rows are added **only when a committed writeup proves them.**

| Category | Skills |
|---|---|
| 🌐 Web & API | Recon, info-disclosure, **SQLi auth bypass**, **account takeover**, **JWT forgery**, auth brute-force, **BOLA / IDOR**, **mass assignment → privesc**, **business-logic abuse (negative-amount transfer)**, **unrestricted upload → stored XSS** *(Days 01–08)* |
| 🤖 AI / LLM red team | AI config/recon analysis *(Day-01; attacks Days 15–16)* |
| 🔎 GraphQL | _added as findings land_ |
| 🐍 Scripting | Python recon prober w/ argparse, rate-limiting *(Day-01)* |
| 📋 Reporting & audit | CVSS scoring, CWE/OWASP mapping, remediation, detection |

---

## 📂 Repository Structure

```
OffSec-Portfolio/
├── README.md               ← you are here
├── WRITEUP_TEMPLATE.md     ← the structure every writeup follows
├── CONTRIBUTING.md
├── .gitignore
├── targets/
│   └── vuln-bank.md        ← setup, scope/ROE, vulnerability tracker
├── resources/
│   ├── setup-guide.md      ← testing environment setup
│   ├── tools-used.md       ← tools reference
│   └── glossary.md         ← key terms
├── reports/                ← capstone pentest report (PDF + Markdown)
├── Day-01/
│   ├── README.md           ← the writeup
│   ├── scripts/            ← any automation for that day
│   └── screenshots/        ← evidence
└── Day-02 … Day-16/
```

---

## ⚖️ Legal & Ethical Disclaimer

> All activities in this repository are performed **exclusively** against intentionally
> vulnerable applications that I run locally or that explicitly authorize security testing
> (vuln-bank, Zero Web App Security). No unauthorized systems are ever targeted. Evidence is
> redacted of any real secrets. This portfolio is for **educational and professional
> demonstration purposes only**.

---

## 📬 Connect

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-0077B5?style=flat&logo=linkedin)](https://linkedin.com/in/olasubomi-edu)
[![GitHub](https://img.shields.io/badge/GitHub-Follow-181717?style=flat&logo=github)](https://github.com/SubbyJay)

<div align="center">
<sub>Built with curiosity, caffeine, and a commitment to learning in public.</sub>
</div>
