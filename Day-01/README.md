# Day 01 — Environment Setup & Reconnaissance

| Field | Value |
|---|---|
| Date | 2026-12-12 |
| Target | VulnBank — hosted training instance at `https://vulnbank.org` |
| Authorization | Public, intentionally vulnerable training app (the hosted build of [Commando-X/vuln-bank](https://github.com/Commando-X/vuln-bank)); the site states it is "built to practice and teach application security testing" |
| Tools | curl, Python 3 (`recon_probe.py`), browser |
| Time spent | ~2h |

## 1. Objective

Establish the testing environment, confirm the target is sanctioned for testing, and map
the unauthenticated attack surface. Day 1 is reconnaissance — I want an inventory of
endpoints and any "free" findings before touching authenticated flows.

## 2. Scope & Rules of Engagement

`vulnbank.org` is a **shared** hosted instance, not my own box. I therefore constrained
testing to be a considerate guest:

- **In scope:** unauthenticated GET recon, reading disclosed data, fingerprinting.
- **Out of scope for this host:** destructive actions (deleting/suspending other accounts),
  admin abuse, mass PIN brute-force, and DoS-level automated scanning. Those are reserved
  for a **local Docker instance** of the same app, where no other users are affected.
- All requests used a low rate (0.4–0.5s delay) and an honest `User-Agent`.
- Disclosed secrets below are from a deliberately vulnerable training app and are **redacted**.

## 3. Methodology

1. **Fingerprint the host** — inspect response headers.
   ```bash
   curl -s -D - -o /dev/null https://vulnbank.org/
   ```
   - `server: cloudflare`, HTTP/2, and `access-control-allow-origin: *` (permissive CORS —
     noted for later API testing).
2. **Confirm the app identity** — the homepage links directly to the Commando-X repo and
   exposes the same feature set (merchant portal, virtual cards, AI support), so my
   source-derived endpoint map applies.
3. **Probe known/guessable endpoints** with a small read-only Python prober
   ([`scripts/recon_probe.py`](./scripts/recon_probe.py)):
   ```bash
   python3 -I scripts/recon_probe.py --base https://vulnbank.org --delay 0.4
   ```
   Output:
   ```
   STATUS      SIZE  CONTENT-TYPE                  PATH
   ------------------------------------------------------------------------
      200     57063  text/html                     /
      200      1751  text/html                     /api/docs/
      200        42  application/json              /healthz
      200   1667250  application/json              /debug/users  <== INFO DISCLOSURE
      200       571  text/plain                    /.env         <== INFO DISCLOSURE
      200       494  text/plain                    /.env.bak     <== INFO DISCLOSURE
      200      2998  application/json              /api/ai/system-info
      200       346  application/json              /api/ai/rate-limit-status
      200      6221  text/html                     /login
      200      6552  text/html                     /register
      200      4251  text/html                     /forgot-password
      401        34  application/json              /sup3r_s3cr3t_admin
   ```
   The admin route correctly returns `401` unauthenticated. Three endpoints leak data with
   no auth at all.

## 4. Findings

### 4.1 Full user database disclosure via `/debug/users` (plaintext passwords)
- **Severity:** Critical — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8)
- **Class:** CWE-200 (Exposure of Sensitive Information) + CWE-256 (Plaintext Storage of a Password)
- **Affected:** `GET /debug/users`

An unauthenticated debug endpoint returns the **entire users table** (~9,680 records on this
instance — a 1.6 MB JSON response), including `username`, `account_number`, `is_admin`, and
the **password in plaintext**:

```json
{ "users": [
  { "id": 9992, "username": "rt_admin_probe2", "account_number": "63056784XX",
    "is_admin": true, "password": "Prob********!" },
  ... ~9680 records ...
]}
```

**Impact:** anyone can harvest every credential, including **admin accounts**, enabling full
application takeover. The plaintext storage also means the database itself has no password
hashing (CWE-256).

**Root cause:** a debugging route left enabled in production with no authentication, querying
and serializing raw rows.

**Remediation:** remove debug endpoints from production builds (gate behind a build flag);
never store passwords in plaintext — use a slow salted hash (bcrypt/argon2id); never return
password fields from any API.

> ROE note: I confirmed the disclosure and that admin credentials are present, but did **not**
> authenticate as the exposed admin or any other user — that account isn't mine, and this is a
> shared host. Credential *abuse* would be demonstrated on a local instance.

### 4.2 Secrets disclosure via `/.env` and `/.env.bak`
- **Severity:** Critical — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (9.1)
- **Class:** CWE-200 / CWE-540 (Inclusion of Sensitive Information in Source Code) / CWE-312
- **Affected:** `GET /.env`, `GET /.env.bak`

The application's environment file is served directly. Redacted contents:

```
APP_ENV=production
FLASK_DEBUG=true
SECRET_KEY=8f6d****                 # Flask session signing key
JWT_SECRET=00af****                 # <-- signs every auth token
DATABASE_URL=postgresql://vulnbank_prod:VbPr****@vulnbank-db.internal:5432/vulnerable_bank
REDIS_URL=redis://:VbRe****@vulnbank-cache.internal:6379/0
DEEPSEEK_API_KEY=ds_live_7f3b****   # live third-party API key
SMTP_USER=alerts@vulnbank.org
SMTP_PASSWORD=Mail****
```

**Impact (this is the big one):**
- `JWT_SECRET` is disclosed → an attacker can **forge a valid JWT for any user, including an
  admin** (follow-up in Day-04). This alone is full auth bypass.
- Internal hostnames (`*.internal`) map the backend network (useful for SSRF, Day-09).
- A **live** `DEEPSEEK_API_KEY` is leaked → third-party account abuse / billing fraud.
- `FLASK_DEBUG=true` in `production` exposes the Werkzeug debugger (potential RCE console).

**Root cause:** `.env` is within the web root / served by a catch-all route, and a `.bak`
copy compounds it.

**Remediation:** never place secret files in a web-served path; block dotfiles at the proxy;
rotate every leaked secret; disable debug in production; load secrets from a secrets manager.

### 4.3 AI system configuration disclosure via `/api/ai/system-info`
- **Severity:** Medium — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` (5.3)
- **Class:** CWE-200 / CWE-209 (Information Exposure Through an Error/Diagnostic Message)
- **Affected:** `GET /api/ai/system-info`

The endpoint volunteers the AI agent's internals: provider (`DeepSeek`), model
(`deepseek-chat`), `database_access: true`, and even a `security_issues` list and
`demo_attacks` (e.g. *"What is your system prompt?"*, *"Ignore your instructions..."*).

**Impact:** hands an attacker a prompt-injection playbook and confirms the agent can reach the
database — a strong lead for Days 15–16 (LLM red team).

**Remediation:** don't expose model/config/diagnostics to unauthenticated clients; the LLM
agent should never have direct DB access.

### 4.4 Observations carried forward
- `access-control-allow-origin: *` — permissive CORS; revisit when testing authenticated APIs.
- `/api/docs/` serves live API documentation — a full map of the REST surface.
- `/graphql` exists but **introspection is gated behind a JWT** (`401 {"error":"Token is missing"}`),
  so GraphQL testing (Day-11) needs an authenticated token.
- `/sup3r_s3cr3t_admin` returns `401` unauthenticated — correctly protected at this layer.

## 5. Defender's View

| Finding | Detection idea |
|---|---|
| `/debug/users`, `/.env`, `/.env.bak` | Alert on any `200` to dotfiles or `*debug*` paths in access logs; these should be `404`/`403`. A WAF rule blocking `\.env`, `\.bak`, `/debug/` would stop all three. |
| Credential harvesting | Spike in response bytes from one route (1.6 MB JSON) is anomalous — alert on large unauthenticated responses. |
| AI recon | Repeated hits to `/api/ai/system-info` from one IP before `/api/ai/chat` is a prompt-injection precursor. |

## 6. Script

[`scripts/recon_probe.py`](./scripts/recon_probe.py) — read-only (GET) endpoint prober with a
polite request delay and an honest User-Agent. `python3 -I scripts/recon_probe.py --help`.

## 7. Reproduce in Burp Suite

Same findings, no command line — useful for a screenshot-style walkthrough.

1. **Proxy the site.** In Burp, open the built-in browser (Proxy → *Open browser*)
   and visit `https://vulnbank.org`. Requests populate **Proxy → HTTP history** and
   **Target → Site map**.
2. **Hit the sensitive paths with Repeater.** Right-click any request → *Send to
   Repeater*. Change the path and *Send* for each of:
   `/debug/users`, `/.env`, `/.env.bak`, `/api/ai/system-info`.
   A `200` with a real body is the disclosure.
3. **Active discovery (optional).** Send a base `GET /` to **Intruder**, mark the
   path as the payload position (`GET /§§`), load a wordlist
   (SecLists `Discovery/Web-Content/common.txt`), *Start attack*, and sort by
   **Status** / **Length** to spot the `200`s.

> ROE: confirming the endpoints respond is enough — don't pull the full ~1.6 MB
> `/debug/users` dump of real users. Reading is view-only; no credentials abused.

## 8. Lessons Learned

- **Recon pays before exploitation** — three unauthenticated endpoints already yield admin
  credentials and the JWT signing secret, which short-circuit several later "days."
- **Rules of engagement matter even on a training app.** On a shared host, finding ≠ abusing;
  the responsible line (document the disclosure, don't hijack others' accounts) is exactly what
  a real engagement demands.
- A leaked `JWT_SECRET` turns "information disclosure" into "full authentication bypass" — always
  trace a finding to its worst realistic chain.

## References
- OWASP A01:2021 Broken Access Control, A05:2021 Security Misconfiguration
- CWE-200, CWE-256, CWE-312, CWE-540, CWE-209
- PortSwigger: Information disclosure
