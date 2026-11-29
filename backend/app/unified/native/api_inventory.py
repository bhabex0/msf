"""Native API endpoint inventory and local checks.

For authorized security testing only.

All tests are offline against captured evidence; no live endpoint is contacted.
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

from ..registry import Tool
from ..schema import Finding, ToolResult
from .common import CAPTURE_REDACTED, evidence_dir, parse_flows

SENSITIVE_PATH = re.compile(r"(?i)(patient|phi|health|medical|account|token|auth|admin|config)")


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_api_inventory", "api", "native", target=target)
    path = Path(options["capture"]) if options.get("capture") else (evidence_dir() / CAPTURE_REDACTED)
    flows = parse_flows(path)
    if not flows:
        res.status = "skipped"
        res.error = f"no flows parsed from {path.name if path else 'capture'}"
        res.cover("Endpoint inventory", "skipped", res.error)
        return res.finish()

    endpoints: dict[tuple[str, str], dict] = {}
    for f in flows:
        u = urlparse(str(f["url"]))
        key = (f["method"], f"{u.scheme}://{u.netloc}{u.path}")
        endpoints.setdefault(key, {"statuses": [], "auth_header": False})
        endpoints[key]["statuses"].append(f["status"])
        endpoints[key]["auth_header"] |= any("authorization" in h for h in f["headers"])

    res.stdout = f"capture={path.name} flows={len(flows)} endpoints={len(endpoints)}"
    res.cover("Endpoint inventory", "tested", f"{len(endpoints)} unique method+path pairs")

    for (method, url), info in sorted(endpoints.items()):
        host = urlparse(url).netloc
        if SENSITIVE_PATH.search(url) and not info["auth_header"]:
            res.add(Finding(f"API-{len(res.findings)+1:03d}",
                            "Sensitive endpoint without Authorization header in capture",
                            "medium", "authz",
                            f"{method} {url} statuses={info['statuses']} (no Authorization header captured)",
                            "Confirm whether the endpoint relies on cookies, app tokens or an IdP session."))
    res.cover("Authenticated workflow", "not_tested",
              "no QA credentials or tokens; post-login ApiService endpoints not invoked")

    methods = {m for m, _ in endpoints}
    res.cover("HTTP method review", "tested", ", ".join(sorted(methods)))
    res.cover("Live fuzzing", "not_tested",
              "no outbound probing; Burp fuzz was run against a local 127.0.0.1 mock only")
    return res.finish()
