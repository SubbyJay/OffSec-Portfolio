#!/usr/bin/env python3
"""
recon_probe.py — passive-ish endpoint prober for the vuln-bank training app.

Sends simple GET requests to a list of known/guessable endpoints and reports
status code, size, and content-type. Read-only (GET only), with a polite delay
between requests so a shared training host is not hammered.

Authorized use only: run this against your own local instance or a sanctioned
training target (e.g. https://vulnbank.org). Do not point it at systems you do
not own or have explicit permission to test.

Usage:
    python3 recon_probe.py --base https://vulnbank.org
    python3 recon_probe.py --base http://localhost:5001 --delay 0.3
"""
import argparse
import sys
import time
import urllib.request
import urllib.error

# Endpoints worth checking unauthenticated. Grouped by intent for readability.
ENDPOINTS = [
    "/", "/api/docs/", "/healthz",
    # info disclosure
    "/debug/users", "/.env", "/.env.bak",
    # AI surface
    "/api/ai/system-info", "/api/ai/rate-limit-status",
    # auth surface
    "/login", "/register", "/forgot-password",
    # admin (should be protected)
    "/sup3r_s3cr3t_admin",
]

UA = "OffSec-Portfolio-Recon/1.0 (educational; vuln-bank training)"


def probe(base, path, timeout):
    url = base.rstrip("/") + path
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
            return r.status, len(body), r.headers.get("Content-Type", "-")
    except urllib.error.HTTPError as e:
        return e.code, len(e.read() or b""), e.headers.get("Content-Type", "-")
    except Exception as e:  # noqa: BLE001 - report and continue
        return None, 0, f"ERROR: {e}"


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True, help="Base URL of the target")
    ap.add_argument("--delay", type=float, default=0.5,
                    help="Seconds between requests (be a good guest; default 0.5)")
    ap.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout")
    args = ap.parse_args()

    print(f"{'STATUS':>6}  {'SIZE':>8}  {'CONTENT-TYPE':<28}  PATH")
    print("-" * 72)
    for path in ENDPOINTS:
        status, size, ctype = probe(args.base, path, args.timeout)
        flag = ""
        if status == 200 and path in ("/debug/users", "/.env", "/.env.bak"):
            flag = "  <== INFO DISCLOSURE"
        print(f"{str(status):>6}  {size:>8}  {str(ctype)[:28]:<28}  {path}{flag}")
        time.sleep(args.delay)
    return 0


if __name__ == "__main__":
    sys.exit(main())
