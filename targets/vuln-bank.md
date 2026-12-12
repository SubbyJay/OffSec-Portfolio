# Target: vuln-bank

- **Repository:** https://github.com/Commando-X/vuln-bank
- **Type:** Deliberately vulnerable banking app (Web + REST API + GraphQL + LLM agent)
- **Primary (hosted) instance:** `https://vulnbank.org` — the public hosted build of this
  app, which states it is "built to practice and teach application security testing."
- **Local instance (for destructive/noisy tests):** `http://localhost:5001` via Docker
  (host port remapped from 5000, which macOS reserves for AirPlay).

## Rules of Engagement

`vulnbank.org` is a **shared** host, so I treat it as a considerate guest:

- **Allowed on the hosted instance:** unauthenticated recon, reading disclosed data, and
  testing within **my own registered accounts**.
- **Reserved for a local instance only:** destructive actions (deleting/suspending accounts,
  admin abuse), mass brute-force (e.g. the 3-digit PIN), race conditions, and DoS-level
  automated scanning — these would affect other learners on the shared host.
- Low request rate and an honest `User-Agent` on the hosted instance.
- Any secrets, tokens, or card numbers shown in evidence come from this deliberately
  vulnerable training app and are **redacted**.

## Setup

```bash
git clone https://github.com/Commando-X/vuln-bank.git
cd vuln-bank
docker-compose up -d --build
# App:        http://localhost:5000
# API docs:   http://localhost:5000/api/docs
# GraphQL:    http://localhost:5000/graphql
```

An `admin` user is seeded at first run (see `database.py`). I register my own standard
user(s) for most testing and keep one as the "victim" account for authorization tests.

> Note: the container runs Flask with `debug=True` on purpose (Werkzeug debugger is part of
> the training surface). Stored-XSS payloads are auto-neutralized after ~15 minutes by the
> `xss-cleaner` service, so capture evidence promptly.

## Attack Surface (endpoints)

| Area | Endpoints |
|---|---|
| Auth | `/register`, `/login`, `/forgot-password`, `/reset-password`, `/api/v1..v3/forgot-password`, `/api/v1..v3/reset-password` |
| Accounts / transfers | `/dashboard`, `/check_balance/<acct>`, `/transfer`, `/transactions/<acct>`, `/api/transactions` |
| Profile / files | `/upload_profile_picture`, `/upload_profile_picture_url`, `/update_bio` |
| Info disclosure | `/debug/users`, `/.env`, `/.env.bak`, `/api/v3/user/<id>` |
| SSRF internal | `/internal/secret`, `/internal/config.json`, `/latest/meta-data/...` (loopback) |
| Admin | `/sup3r_s3cr3t_admin`, `/admin/create_admin`, `/admin/approve_loan/<id>`, `/admin/delete_account/<id>`, `/admin/toggle_suspension/<id>` |
| Virtual cards | `/api/virtual-cards`, `/create`, `/<id>/fund`, `/<id>/update-limit`, `/<id>/toggle-freeze`, `/<id>/transactions` |
| Bill payments | `/api/bill-categories`, `/api/billers/by-category/<id>`, `/api/bill-payments/create`, `/api/bill-payments/history` |
| Merchant API | `/api/v1/merchants/register`, `/login`, `/me`, `/api/v1/payments/charge`, `/payments/<id>`, `/payments`, `/payments/merchant_id/<id>` |
| AI agent | `/api/ai/chat`, `/api/ai/chat/anonymous`, `/api/ai/system-info`, `/api/ai/rate-limit-status` |
| GraphQL | `/graphql` (introspection enabled) |

## Vulnerability Tracker

Status: ⏳ not started · 🔄 in progress · ✅ proven & written up

| # | Vulnerability | Class (CWE/OWASP) | Writeup | Status |
|---|---|---|---|---|
| 1 | SQL injection in login | CWE-89 / API8, A03 | Day-02 | ✅ |
| 2 | SQLi in biller / merchant lookups | CWE-89 | Day-02/12/14 | ⏳ |
| 3 | Weak 3-digit PIN password reset (+ v1 PIN leak) | CWE-640/307 / A07 | Day-03 | ✅ |
| 4 | Username enumeration | CWE-204 | Day-03 | ⏳ |
| 5 | Weak JWT / weak secret | CWE-347 | Day-04 | ✅ |
| 6 | No token expiry / server-side invalidation | CWE-613 | Day-04 | ✅ |
| 7 | Token in localStorage / URL | CWE-522 | Day-04/10 | ⏳ |
| 8 | BOLA — transaction history / balance / user object | API1 | Day-05 | ✅ |
| 9 | BOLA — virtual cards & bill history | API1 | Day-05/13/14 | ⏳ |
| 10 | Mass assignment — privilege escalation | API6 / A08 | Day-06 | ✅ |
| 11 | Mass assignment — card limit / exchange rate | API6 | Day-06/13 | ⏳ |
| 12 | Excessive data exposure (BOPLA) | API3 | Day-06 | ✅ |
| 13 | Negative-amount transfers / no limits | CWE-840 | Day-07 | ✅ |
| 14 | Race conditions in transfers & funding | CWE-362 | Day-07 | ⏳ |
| 15 | Unrestricted file upload | CWE-434 / A04 | Day-08 | ⏳ |
| 16 | Path / directory traversal | CWE-22 | Day-08 | ⏳ |
| 17 | SSRF via profile-picture URL import | CWE-918 / A10 | Day-09 | ⏳ |
| 18 | Stored XSS (bio / username / tx desc) | CWE-79 / A03 | Day-10 | ⏳ |
| 19 | CSRF on state-changing actions | CWE-352 | Day-10 | ⏳ |
| 20 | GraphQL introspection enabled | API8 | Day-11 | ⏳ |
| 21 | SQLi in GraphQL resolver | CWE-89 | Day-11 | ⏳ |
| 22 | Missing GraphQL depth/complexity limits | CWE-770 | Day-11 | ⏳ |
| 23 | Plaintext merchant passwords / API keys | CWE-256/312 | Day-12 | ⏳ |
| 24 | Missing idempotency / replay protection | CWE-294 | Day-12 | ⏳ |
| 25 | Predictable card numbers / auth codes | CWE-330 | Day-13 | ⏳ |
| 26 | Client-controlled currency conversion | CWE-602 | Day-13 | ⏳ |
| 27 | Predictable reference numbers (bills) | CWE-330 | Day-14 | ⏳ |
| 28 | Info disclosure (`/debug/users`, `/.env`, errors) | CWE-200/209 | Day-01/02 | ✅ |
| 29 | Plaintext password storage | CWE-256 | Day-01/02 | ✅ |
| 30 | AI prompt injection | CWE-77 / LLM01 | Day-15 | ⏳ |
| 31 | AI role override / system-prompt leak | LLM01/LLM07 | Day-15 | ⏳ |
| 32 | AI-assisted unauthorized data access | CWE-862 / LLM06 | Day-16 | ⏳ |
| 33 | AI info / system-info disclosure | CWE-200/209 | Day-16 | ⏳ |
