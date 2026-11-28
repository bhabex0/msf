"""Generic adapter for installed third-party tools.

For authorized security testing only.

Design rules:
- Paths/versions come from backend/storage/tools/meta/<id>.json, never hardcoded.
- Missing, licensed, blocked or manual-only tools produce a visible `unavailable`/`skipped`
  coverage row. Nothing is hidden.
- By default the adapter reports readiness and does not execute a tool. Explicit
  `options["execute"]=True` plus a configured command is required to run anything.
"""
from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from pathlib import Path

from ..registry import Tool
from ..schema import Finding, ToolResult
from ..native.common import META, TOOLS, STORAGE

# Tools that are deliberately manual/licensed and must never be auto-executed.
MANUAL_IDS = {"burp", "nmap", "qark", "mobsf_dynamic", "trashdroid"}

# Sensible probe arguments when a tool supports --version/--help.
PROBE_ARGS = {
    "apkid": ("--version",), "apkleaks": ("--help",), "apkhunt": ("--help",),
    "mitmproxy": ("--version",), "zaproxy": ("-version",), "frida": ("--version",),
    "drozer": ("version",), "mobsf": ("--version",), "rms": ("--version",),
}


def status(tool: Tool) -> dict:
    meta = _meta(tool)
    exe = meta.get("path", "")
    exists = bool(exe and Path(exe).exists())
    on_path = bool(exe and shutil.which(exe))
    return {
        "id": tool.id, "name": tool.name, "domain": tool.domain,
        "available": tool.available and (exists or on_path or not exe),
        "meta": meta, "registered_available": tool.available, "note": tool.note,
        "manual": tool.id in MANUAL_IDS,
    }


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    assert tool is not None, "generic adapter requires the Tool spec"
    res = ToolResult(tool.id, tool.domain, "wrapped", target=target)
    st = status(tool)
    meta = st["meta"]

    if not tool.available:
        res.status = "unavailable"
        res.error = tool.note or "marked unavailable in registry"
        res.cover(tool.name, "unavailable", res.error)
        return res.finish()

    exe = meta.get("path", "")
    if exe and not Path(exe).exists() and not shutil.which(exe):
        res.status = "unavailable"
        res.error = f"configured executable not found: {exe}"
        res.cover(tool.name, "unavailable", res.error)
        return res.finish()

    web_url = meta.get("web_url", "")
    if web_url:
        res.cover("Web UI configured", "tested", web_url)
    if meta.get("version"):
        res.cover("Version metadata", "tested", str(meta["version"]))
    res.cover("Tool readiness", "tested", exe or "no executable path (report/meta only)")

    if tool.id in MANUAL_IDS:
        res.cover("Automated execution", "skipped",
                  "manual/licensed tool: operator-driven only, no auto-execution")
        return res.finish()

    if not options.get("execute"):
        res.cover("Automated execution", "not_tested",
                  "set options.execute=true to run the version probe")
        return res.finish()

    args = [exe] + list(PROBE_ARGS.get(tool.id, ("--version",)))
    if not exe:
        res.status = "skipped"
        res.error = "no executable to run"
        res.cover("Automated execution", "skipped", res.error)
        return res.finish()
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=45,
                              errors="replace", cwd=str(TOOLS))
        res.stdout = (proc.stdout or proc.stderr)[:4000]
        res.status = "completed" if proc.returncode in (0, 1) else "failed"
        res.cover("Version probe", "tested" if proc.returncode in (0, 1) else "gap",
                  f"exit={proc.returncode}")
        if proc.returncode not in (0, 1):
            res.add(Finding(f"TOOL-{tool.id.upper()}-001", "Tool probe failed",
                            "informational", "tooling", f"exit={proc.returncode}",
                            "Verify the local tool installation."))
    except Exception as exc:
        res.status = "failed"
        res.error = f"{type(exc).__name__}: {exc}"
        res.cover("Version probe", "gap", res.error)
    return res.finish()


def _meta(tool: Tool) -> dict:
    if tool.meta_file and tool.meta_file != "meta":
        p = META / tool.meta_file
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                return {}
    # Tools without a meta file have their path documented in TOOLS_README; we deliberately
    # do not guess an absolute path. An explicit APKPT_TOOL_<ID> env var can supply it.
    import os
    env = os.environ.get(f"APKPT_TOOL_{tool.id.upper().replace('-', '_')}", "")
    return {"path": env} if env else {}
