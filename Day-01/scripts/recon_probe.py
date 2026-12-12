#!/usr/bin/env python3
"""
Probe a list of known VulnBank endpoints with plain GET requests and report what
each one returns (status, size, content-type).

This is read-only recon: it only sends GETs, waits a moment between them so a
shared training host isn't hammered, and flags the endpoints that shouldn't be
readable without logging in.

Authorized use only: your own local instance or a sanctioned training target.

Example:
    python3 recon_probe.py --base https://vulnbank.org
    python3 recon_probe.py --base http://localhost:5001 --delay 0.3
"""

import argparse
import time
import urllib.request
import urllib.error

# Endpoints worth checking without a login. The ones in SENSITIVE should never
# return 200 to an anonymous user, so we call those out when they do.
ENDPOINTS = [
    "/", "/api/docs/", "/healthz",
    "/debug/users", "/.env", "/.env.bak",
    "/api/ai/system-info", "/api/ai/rate-limit-status",
    "/login", "/register", "/forgot-password",
    "/sup3r_s3cr3t_admin",
]
SENSITIVE = {"/debug/users", "/.env", "/.env.bak"}

USER_AGENT = "OffSec-Portfolio-Recon/1.0 (educational; vuln-bank training)"


def probe(base_url, path, timeout):
    """GET one endpoint. Return (status, body_size, content_type)."""
    url = base_url.rstrip("/") + path
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
            return response.status, len(body), response.headers.get("Content-Type", "-")
    except urllib.error.HTTPError as error:
        body = error.read() or b""
        return error.code, len(body), error.headers.get("Content-Type", "-")
    except urllib.error.URLError as error:
        return None, 0, f"ERROR: {error.reason}"


def main():
    parser = argparse.ArgumentParser(description="Read-only endpoint prober for VulnBank.")
    parser.add_argument("--base", required=True, help="base URL of the target")
    parser.add_argument("--delay", type=float, default=0.5,
                        help="seconds to wait between requests (default 0.5)")
    parser.add_argument("--timeout", type=float, default=20.0, help="per-request timeout")
    args = parser.parse_args()

    print(f"{'STATUS':>6}  {'SIZE':>8}  {'CONTENT-TYPE':<28}  PATH")
    print("-" * 72)

    for path in ENDPOINTS:
        status, size, content_type = probe(args.base, path, args.timeout)
        note = ""
        if status == 200 and path in SENSITIVE:
            note = "  <== INFO DISCLOSURE"
        print(f"{str(status):>6}  {size:>8}  {str(content_type)[:28]:<28}  {path}{note}")
        time.sleep(args.delay)


if __name__ == "__main__":
    main()
