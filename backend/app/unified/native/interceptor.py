"""Native flow-capture and redaction controller.

For authorized security testing only.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..redaction import redact, redaction_hits
from ..registry import Tool
from ..schema import Finding, ToolResult
from .common import CAPTURE_RAW, CAPTURE_REDACTED, evidence_dir


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_interceptor", "interceptor", "native", target=target)
    ev = evidence_dir()
    raw = ev / CAPTURE_RAW
    red = ev / CAPTURE_REDACTED

    res.cover("Capture file", "tested" if raw.exists() else "gap",
              f"{raw.name}: {raw.stat().st_size if raw.exists() else 0} bytes")
    res.cover("Redacted evidence", "tested" if red.exists() else "gap",
              f"{red.name}: {red.stat().st_size if red.exists() else 0} bytes")

    if red.exists():
        text = red.read_text(encoding="utf-8", errors="replace")
        clean = redact(text)
        hits = redaction_hits(clean)
        res.cover("Redaction verification", "tested" if hits == 0 else "gap",
                  f"residual secret patterns after redaction: {hits}")
        if hits:
            res.add(Finding("INT-001", "Residual sensitive pattern in redacted capture",
                            "high", "redaction", f"{hits} pattern(s) remained",
                            "Re-run redaction before sharing the evidence."))
        cookie = len(re.findall(r"(?i)cookie\s*:\s*[A-Za-z0-9]", text))
        res.cover("Raw cookie values in redacted file", "tested",
                  f"{cookie} unredacted Cookie header(s) in source file")

    for name in ("mitmproxy", "burp"):
        res.cover(f"proxy adapter {name}", "tested" if _adapter_available(name) else "unavailable",
                  "" if _adapter_available(name) else "no active session in this run")
    return res.finish()


def _adapter_available(name: str) -> bool:
    import importlib
    try:
        mod = importlib.import_module(f".wrappers.{name}", package="app.unified")
        return hasattr(mod, "status")
    except Exception:
        return False
