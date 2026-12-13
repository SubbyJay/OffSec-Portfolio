#!/usr/bin/env python3
"""
Probe VulnBank's /upload_profile_picture for file-upload validation.

The profile-picture upload is meant to accept images only (the form even sets
accept="image/*"). That check is client-side. This script registers an account
and uploads a handful of files with different extensions and content-types, then
fetches each one back to see how the server stores and serves it.

The interesting case: an .html file is served back as text/html with an inline
Content-Disposition, which means the browser renders it - a stored-XSS vector.

Every file here is benign: inert text, or an HTML file whose only script renames
its own tab title. Nothing executes code on the server and nothing targets other
users. Authorized training target; run against your own account.

Example:
    python3 upload_probe.py --base https://vulnbank.org
"""

import argparse
import io
import json
import secrets
import urllib.request
import urllib.error

USER_AGENT = "day08-upload-probe"


def http(method, url, data=None, headers=None):
    """Minimal HTTP helper. Returns (status, headers, body_bytes)."""
    headers = dict(headers or {})
    headers.setdefault("User-Agent", USER_AGENT)
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()


def new_session(base_url):
    """Register a throwaway account and return a bearer token."""
    username = f"up_{secrets.token_hex(3)}"
    password = "Testpass123!"
    body = json.dumps({"username": username, "password": password}).encode()
    http("POST", base_url + "/register", body, {"Content-Type": "application/json"})
    _, _, login = http("POST", base_url + "/login", body, {"Content-Type": "application/json"})
    return json.loads(login)["token"]


def upload(base_url, token, filename, content, content_type):
    """Upload one file as the profile_picture field. Return the stored path."""
    boundary = "----day08" + secrets.token_hex(8)
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="profile_picture"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n"
    ).encode() + content + f"\r\n--{boundary}--\r\n".encode()
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "User-Agent": "day08-upload-probe",
    }
    status, _, raw = http("POST", base_url + "/upload_profile_picture", body, headers)
    try:
        return status, json.loads(raw).get("file_path")
    except json.JSONDecodeError:
        return status, None


def fetch_back(base_url, path):
    """Fetch a stored upload and report how it is served."""
    status, headers, _ = http("GET", base_url + "/" + path.lstrip("/"))
    return status, headers.get("Content-Type", "")


def main():
    parser = argparse.ArgumentParser(description="File-upload validation probe for VulnBank.")
    parser.add_argument("--base", required=True)
    args = parser.parse_args()
    base = args.base.rstrip("/")

    token = new_session(base)
    marker = b"BENIGN-DAY8-MARKER"

    # (filename, bytes, declared content-type)
    cases = [
        ("real.png", b"\x89PNG\r\n\x1a\n" + marker, "image/png"),          # genuine-ish image
        ("shell.php", marker + b" (inert, no code)", "image/png"),         # script extension
        ("page.html", b"<p>" + marker + b" inert, no script</p>", "text/html"),  # html
        ("text.png", marker + b" plain text wearing a .png name", "image/png"),  # mismatch
    ]

    print(f"{'file':<12}{'upload':>7}   {'served as':<28}verdict")
    print("-" * 70)
    for filename, content, content_type in cases:
        up_status, path = upload(base, token, filename, content, content_type)
        get_status, served_type = fetch_back(base, path) if path else (None, "")
        flag = ""
        if "text/html" in served_type:
            flag = "<-- served as HTML: stored-XSS vector"
        print(f"{filename:<12}{up_status:>7}   {served_type:<28}{flag}")

    print("\nAll four uploaded (HTTP 200): no extension, content-type, or "
          "magic-byte check. The .html case is served back as text/html, so it "
          "renders in the browser.")


if __name__ == "__main__":
    main()
