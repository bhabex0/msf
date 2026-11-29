"""Native network/TLS analyzer over captured flows.

For authorized security testing only.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..registry import Tool
from ..schema import Finding, ToolResult
from .common import CAPTURE_REDACTED, evidence_dir, parse_flows

WEAK_TLS = re.compile(r"TLSv1(\.0|\.1)\b|SSLv[23]", re.I)
WEAK_CIPHER = re.compile(r"RC4|DES|EXPORT|NULL|MD5", re.I)


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_network", "network", "native", target=target)
    path = Path(options["capture"]) if options.get("capture") else (evidence_dir() / CAPTURE_REDACTED)
    flows = parse_flows(path)
    if not flows:
        res.status = "skipped"
        res.error = f"no flows parsed from {path.name if path else 'capture'}"
        res.cover("Cleartext detection", "skipped", res.error)
        res.cover("TLS analysis", "skipped", res.error)
        return res.finish()

    res.stdout = f"capture={path.name} flows={len(flows)}"
    res.cover("Flow parsing", "tested", f"{len(flows)} flows")

    cleartext = [f for f in flows if str(f["url"]).startswith("http://")]
    app_cleartext = [f for f in cleartext if not _is_connectivity(f["url"])]
    for f in app_cleartext[:10]:
        res.add(Finding(f"NET-{len(res.findings)+1:03d}", "Cleartext application request",
                        "high", "transport", f"{f['method']} {f['url']} status={f['status']}",
                        "Enforce HTTPS for all app endpoints."))
    res.cover("Cleartext detection", "tested",
              f"{len(cleartext)} http flows, {len(app_cleartext)} app-attributed")

    tls_text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    versions = sorted(set(re.findall(r"TLSv\d(?:\.\d)?", tls_text)))
    ciphers = sorted(set(re.findall(r"TLS_[A-Z0-9_]+", tls_text)))
    if versions:
        res.cover("TLS versions observed", "tested", ", ".join(versions))
    else:
        res.cover("TLS versions", "gap", "no TLS version metadata in curated capture")
    if WEAK_TLS.search(tls_text) or WEAK_CIPHER.search(tls_text):
        res.add(Finding(f"NET-{len(res.findings)+1:03d}", "Weak TLS parameter observed",
                        "high", "transport", "weak version/cipher token in capture",
                        "Disable TLS 1.0/1.1 and weak ciphers."))
    else:
        res.cover("Weak TLS parameters", "tested", "no weak version/cipher token in capture")
    for c in ciphers:
        res.cover("cipher " + c, "tested", "observed in capture")
    return res.finish()


def _is_connectivity(url: str) -> bool:
    return any(k in url.lower() for k in ("generate_204", "connectivity", "captive", "clients3.google"))
