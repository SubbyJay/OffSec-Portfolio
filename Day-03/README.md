# Day 03 — Weak Password Reset → Account Takeover

| Field | Value |
|---|---|
| Date | 2026-12-12 |
| Target | VulnBank — `https://vulnbank.org`, `/api/v{1,2,3}/forgot-password` + `/reset-password` |
| Authorization | Sanctioned training app; brute-force run against **my own** account only |
| Tools | curl, Python 3 (`pin_bruteforce.py`) |
| Time spent | ~2h |

## 1. Objective

Assess the password-reset mechanism. The app uses a **3-digit PIN**; I want to determine
whether the reset flow can be abused to take over an account, and demonstrate it responsibly.

## 2. Scope & ROE

The reset flow is: `POST /api/v{n}/forgot-password {username}` → a PIN is generated →
`POST /api/v{n}/reset-password {username, reset_pin, new_password}`. There are three versioned
variants. I tested all three for behaviour but only **brute-forced my own account** (`sj_test_5ae23c`),
which resets *my* password. The ~243 requests this took are the evidence of "no rate limiting";
I kept a small inter-request delay to be a considerate guest on the shared host.

## 3. Methodology & Findings

### 3.1 Finding A — Reset PIN disclosed in the API response (`/api/v1`)
- **Severity:** Critical — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8)
- **Class:** CWE-200 (Information Exposure) + CWE-640 (Weak Password Recovery)
- **Affected:** `POST /api/v1/forgot-password`

The v1 endpoint returns the secret PIN **directly in the response body**:
```json
POST /api/v1/forgot-password  {"username":"sj_test_5ae23c"}
--> {"message":"Reset PIN has been sent to your email.",
     "debug_info":{"pin":"740","pin_length":3,"username":"sj_test_5ae23c"}}
```
Combined with Day-01's `/debug/users` (which lists every username unauthenticated), an attacker
can take over **any account** with two requests and **no brute-force at all**: request the PIN,
read it from the JSON, then reset the password.

### 3.2 Finding B — 3-digit PIN with no rate limiting → brute-force ATO (`/api/v2`, `/api/v3`)
- **Severity:** Critical — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8)
- **Class:** CWE-640 (Weak Recovery) + CWE-307 (Improper Restriction of Excessive Auth Attempts)
- **Affected:** `POST /api/v2/reset-password`, `/api/v3/reset-password`

v2/v3 do **not** leak the PIN — but the PIN is only 3 digits (000–999 = **1000 values**) and the
reset endpoint applies **no attempt limit or lockout**. I triggered a reset (PIN unknown to me)
and brute-forced it with [`scripts/pin_bruteforce.py`](./scripts/pin_bruteforce.py):

```
[trigger] HTTP 200 | Reset PIN has been sent to your email.
[brute] trying 000-999 on /api/v2/reset-password ...
[brute] ...100 tried
[brute] ...200 tried
[brute] SUCCESS at PIN 242 after 243 attempts (126.6s) | Password has been reset successfully
```
Wrong attempts simply return `400 {"message":"Invalid reset PIN"}` — **243 consecutive failures
triggered no throttling, CAPTCHA, or lockout.** I then confirmed full takeover by logging in with
the password I set:
```
POST /login  {"username":"sj_test_5ae23c","password":"<new, redacted>"}
--> HTTP 200 {"message":"Login successful","username":"sj_test_5ae23c"}
```

**Impact:** any account is takeover-able within at most 1000 requests (seconds to a couple of
minutes). A keyed PIN per account means an attacker scripts this across every username from
`/debug/users` → mass compromise.

**Root cause:** a tiny secret keyspace (3 digits), no rate limiting / lockout on the verify step,
and (in v1) echoing the secret to the client.

## 4. Remediation
- Use a **long, cryptographically-random** reset token (≥128 bits), not a 3-digit PIN.
- Deliver it **out-of-band** (email/SMS) and **never** return it in an API response.
- Rate-limit and lock the verify step: cap attempts per token/account/IP, expire the token
  quickly (e.g. 15 min) and invalidate it after N failures or first success.
- Make the token single-use and bound to the requesting session.

## 5. Defender's View

| Signal | Detection |
|---|---|
| Brute-force | Many `POST /reset-password` with `400` for one username/IP in a short window → alert + lock. |
| PIN disclosure (v1) | DLP/log rule: response bodies from `/forgot-password` should never contain a `pin` field. |
| Mass ATO | One IP requesting `forgot-password` for many distinct usernames = enumeration/takeover sweep. |
| Success anomaly | A `reset-password` `200` immediately preceded by dozens of `400`s from the same source. |

## 6. Script

[`scripts/pin_bruteforce.py`](./scripts/pin_bruteforce.py) — brute-forces the PIN for a username
**you** supply (your own), stops on first success, flags if v1 leaks the PIN, and rate-limits
itself. `python3 -I scripts/pin_bruteforce.py --help`.

## 7. Reproduce in Burp Suite

This is the textbook use case for **Burp Intruder**.

1. **Finding A (no brute needed).** Send `POST /api/v1/forgot-password` with
   `{"username":"<you>"}` through Repeater — the response's `debug_info.pin` hands
   you the PIN directly.
2. **Finding B — brute force v2/v3.**
   - Trigger a reset for your own account, then capture the verify request
     `POST /api/v2/reset-password` (with a dummy PIN) and *Send to Intruder*.
   - **Positions:** clear all, then mark only the PIN value → `"pin":"§000§"`.
   - **Payloads:** type *Numbers*, from `0` to `999`, step `1`, with *Min integer
     digits = 3* (so you get `000`–`999`).
   - *Start attack*, then sort results by **Status** or **Length** — the hit
     returns the success message instead of `Invalid reset PIN`.
3. Confirm takeover by logging in with the password you set.

> ROE: brute-force is noisy — run it against **your own** account only. Mass
> brute-forcing other usernames from `/debug/users` is reserved for a local
> instance.

## 8. Lessons Learned

- **Keyspace is everything.** A 3-digit secret is not a secret; even perfect delivery can't save a
  1000-value space once rate limiting is missing.
- The v1/v2/v3 split is a nice lesson in itself: the *same* feature shipped with different mistakes
  (leak the secret vs. allow unlimited guesses) — both end in the same place (ATO).
- Chains with Day-01: `/debug/users` provides the usernames, this provides the takeover.

## References
- OWASP A07:2021 Identification & Authentication Failures · CWE-640, CWE-307, CWE-200
- OWASP Forgot Password Cheat Sheet
