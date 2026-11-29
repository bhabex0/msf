"""Native web-application-security analyzer over captured responses.

For authorized security testing only.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..registry import Tool
from ..schema import Finding, ToolResult
from .common import CAPTURE_REDACTED, evidence_dir, parse_flows

SECURITY_HEADERS = {
    "strict-transport-security": ("high", "Missing HSTS on an HTTPS response."),
    "x-content-type-options": ("medium", "MIME sniffing protection missing."),
    "x-frame-options": ("medium", "Clickjacking protection missing (or use CSP frame-ancestors)."),
    "content-security-policy": ("medium", "No content security policy observed."),
    "referrer-policy": ("low", "Referrer policy not set."),
}


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_webappsec", "webappsec", "native", target=target)
    path = Path(options["capture"]) if options.get("capture") else (evidence_dir() / CAPTURE_REDACTED)
    flows = parse_flows(path)
    if not flows:
        res.status = "skipped"
        res.error = f"no flows parsed from {path.name if path else 'capture'}"
        res.cover("Response hardening", "skipped", res.error)
        return res.finish()

    res.stdout = f"capture={path.name} flows={len(flows)}"
    https_flows = [f for f in flows if str(f["url"]).startswith("https://")]
    res.cover("Response hardening", "tested", f"{len(https_flows)} HTTPS responses analysed")

    for header, (sev, rec) in SECURITY_HEADERS.items():
        present = sum(1 for f in https_flows if header in f["headers"])
        if https_flows and present == 0:
            res.add(Finding(f"WEB-{len(res.findings)+1:03d}", f"Missing header {header}",
                            sev, "web-config", f"0/{len(https_flows)} HTTPS responses set {header}",
                            rec, references=["OWASP ASVS"]))
        else:
            res.cover("header " + header, "tested", f"{present}/{len(https_flows)} responses")

    cookie_flows = 0
    insecure_cookies = 0
    for f in https_flows:
        raw = " ".join(f"{k}: {v}" for k, v in f["headers"].items())
        if "set-cookie" in raw.lower():
            cookie_flows += 1
            if not re.search(r"(?i)(secure|httponly|samesite)", raw):
                insecure_cookies += 1
    res.cover("Cookie flags", "tested" if cookie_flows else "gap",
              f"{cookie_flows} responses with Set-Cookie (values redacted)")
    if insecure_cookies:
        res.add(Finding(f"WEB-{len(res.findings)+1:03d}", "Cookie missing Secure/HttpOnly/SameSite",
                        "medium", "web-config", f"{insecure_cookies} responses lacked flags",
                        "Set Secure, HttpOnly and SameSite on all session cookies."))
    return res.finish()
