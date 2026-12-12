# Day XX — <Topic>

| Field | Value |
|---|---|
| Date | YYYY-MM-DD |
| Target | vuln-bank (local Docker, http://localhost:5000) |
| Authorization | Self-hosted intentionally vulnerable app — see targets/vuln-bank.md |
| Tools | Burp Suite, curl, Python 3, ... |
| Time spent | ~Xh |

## 1. Objective
What I set out to prove, in 2-3 sentences.

## 2. Scope
- In scope:
- Out of scope:

## 3. Methodology
1. Step — command / request, and *why*
2. What failed and what I changed
3. ...

## 4. Findings

### 4.1 <Finding title>
- **Severity:** High — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (8.1)
- **Class:** CWE-89 / OWASP A03:2021 (or API/LLM Top 10 item)
- **Affected:** `POST /endpoint`, parameter `x`

**Evidence**
```http
POST /endpoint HTTP/1.1
...
```
![evidence](./screenshots/finding-1.png)

**Root cause:** ...

**Remediation:** ... (reference the secure pattern a dev should use)

## 5. Defender's View
How this would be detected — log line, WAF rule, or SIEM/query idea.

## 6. Script
`scripts/<name>.py` — what it does, how to run (`python3 <name>.py --help`).

## 7. Lessons Learned
-
-
-

## References
- OWASP / PortSwigger / CWE links
