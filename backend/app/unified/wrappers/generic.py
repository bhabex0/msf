"""Generic adapter for installed third-party tools.

For authorized security testing only.

Design rules:
- Paths/versions come from backend/storage/tools/meta/<id>.json, never hardcoded. When a meta
  file marks a tool as a Python package, the matching console script is discovered from the
  active interpreter's Scripts directory or PATH.
- Missing, licensed, blocked, manual-only and unconfigured tools produce a visible
  `unavailable`/`skipped` coverage row with the reason. Nothing is hidden.
- By default the adapter reports readiness and does not execute a tool. Explicit
  `options["execute"]=True` runs a safe version probe. `options["scan"]=True` runs the small set
  of verified non-interactive scan commands. `options["command"]` allows an operator-supplied
  argv for any other tool.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from ..registry import Tool
from ..schema import Finding, ToolResult
from ..native.common import META, TOOLS

# Tools that are deliberately manual/licensed/blocked and must never be auto-executed.
MANUAL_IDS = {"burp", "nmap", "qark", "mobsf_dynamic", "trashdroid"}

# Console-script names for packages whose meta path is the literal "python package".
CONSOLE_SCRIPTS = {
    "apkleaks": "apkleaks", "apkid": "apkid", "mitmproxy": "mitmproxy",
    "frida": "frida", "drozer": "drozer", "scrcpy": "scrcpy",
}

# Safe version/help probes. Interactive tools stay operator-driven.
PROBE_ARGS = {
    "apkid": ("--version",), "apkleaks": ("--help",), "mitmproxy": ("--version",),
    "zaproxy": ("-version",), "frida": ("--version",), "drozer": ("version",),
    "mobsf": ("--version",), "scrcpy": ("--version",),
}

# Verified non-interactive scan commands. Each placeholder is substituted at run time.
SCAN_COMMANDS = {
    "apkleaks": ("{exe}", "-f", "{target}", "--json"),
    "apkid": ("{exe}", "-j", "{target}"),
}


def _scripts_dir() -> Path:
    """Console-script directory of the running interpreter (never a hardcoded absolute path)."""
    return Path(sys.executable).resolve().parent / "Scripts"


def configured_executable(tool: Tool) -> tuple[str, bool, str]:
    """Return (executable, usable, reason). Never guesses a fixed absolute path."""
    meta = _meta(tool)
    raw = str(meta.get("path", "") or "").strip()

    if not raw:
        env = os.environ.get(f"APKPT_TOOL_{tool.id.upper().replace('-', '_')}", "").strip()
        if env:
            raw = env
        else:
            script = CONSOLE_SCRIPTS.get(tool.id, "")
            discovered = shutil.which(script) if script else ""
            if not discovered and script:
                candidate = _scripts_dir() / (script + (".exe" if os.name == "nt" else ""))
                discovered = str(candidate) if candidate.exists() else ""
            if discovered:
                raw = discovered
            else:
                return "", False, "missing configuration: no executable path; set " \
                       f"APKPT_TOOL_{tool.id.upper().replace('-', '_')} or add a meta file"

    if raw == "python package":
        script = CONSOLE_SCRIPTS.get(tool.id, "")
        discovered = shutil.which(script) if script else ""
        if not discovered and script:
            candidate = _scripts_dir() / (script + (".exe" if os.name == "nt" else ""))
            discovered = str(candidate) if candidate.exists() else ""
        if discovered:
            return discovered, True, ""
        spec = None
        try:
            spec = importlib.util.find_spec(tool.id)
        except Exception:
            pass
        if spec:
            return "", False, "package is importable but has no console script; automated run skipped"
        return "", False, "python package not found in this interpreter"

    if Path(raw).exists() or shutil.which(raw):
        return raw, True, ""
    return raw, False, f"configured executable not found: {raw}"


def status(tool: Tool) -> dict:
    exe, ok, reason = configured_executable(tool)
    meta = _meta(tool)
    if ok and not tool.available:
        reason = tool.note or "marked unavailable in registry"
    return {
        "id": tool.id, "name": tool.name, "domain": tool.domain,
        "available": bool(tool.available and ok),
        "reason": reason or "",
        "executable": exe,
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

    exe, ok, reason = configured_executable(tool)
    if not ok:
        res.status = "unavailable"
        res.error = reason
        res.cover("Tool configuration", "unavailable", reason)
        return res.finish()

    web_url = meta.get("web_url", "")
    if web_url:
        res.cover("Web UI configured", "tested", web_url)
    if meta.get("version"):
        res.cover("Version metadata", "tested", str(meta["version"]))
    res.cover("Tool readiness", "tested", exe)

    if tool.id in MANUAL_IDS:
        res.cover("Automated execution", "skipped",
                  "manual/licensed tool: operator-driven only, no auto-execution")
        return res.finish()

    if not options.get("execute"):
        res.cover("Automated execution", "not_tested",
                  "set options.execute=true to run the version probe")
        return res.finish()

    argv = _build_argv(tool, target, options, exe)
    if argv is None:
        res.cover("Automated scan", "skipped",
                  "no verified non-interactive scan command; use options.command or run manually")
        return res.finish()

    label = "Automated scan" if options.get("scan") or options.get("command") else "Version probe"
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=180,
                              errors="replace", cwd=str(TOOLS))
        res.stdout = (proc.stdout or proc.stderr)[:4000]
        ok_run = proc.returncode in (0, 1)
        res.status = "completed" if ok_run else "failed"
        res.cover(label, "tested" if ok_run else "gap", f"exit={proc.returncode}")
        if label == "Automated scan":
            summary = (proc.stdout or proc.stderr or "").strip()[:300] or "no output"
            res.add(Finding(f"TOOL-{tool.id.upper()}-001", f"{tool.name} scan output captured",
                            "informational", "tooling", summary,
                            "Review the captured output; no finding is inferred from tool output alone."))
        if not ok_run:
            res.add(Finding(f"TOOL-{tool.id.upper()}-002", "Tool probe failed",
                            "informational", "tooling", f"exit={proc.returncode}",
                            "Verify the local tool installation."))
    except Exception as exc:
        res.status = "failed"
        res.error = f"{type(exc).__name__}: {exc}"
        res.cover(label, "gap", res.error)
    return res.finish()


def _build_argv(tool: Tool, target: str, options: dict, exe: str) -> list[str] | None:
    override = options.get("command")
    if override:
        raw = override if isinstance(override, list) else shlex.split(str(override))
        return [_substitute(str(a), exe, target) for a in raw]
    if options.get("scan") and tool.id in SCAN_COMMANDS:
        if not target or not Path(target).is_file():
            return None
        return [_substitute(str(a), exe, target) for a in SCAN_COMMANDS[tool.id]]
    return [exe] + list(PROBE_ARGS.get(tool.id, ("--version",)))


def _substitute(value: str, exe: str, target: str) -> str:
    return value.replace("{exe}", exe).replace("{target}", target)


def _meta(tool: Tool) -> dict:
    if tool.meta_file and tool.meta_file != "meta":
        p = META / tool.meta_file
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                return {}
    # Tools without a meta file are resolved from the active interpreter's console scripts
    # or an explicit APKPT_TOOL_<ID> override; never from a hardcoded absolute path.
    env = os.environ.get(f"APKPT_TOOL_{tool.id.upper().replace('-', '_')}", "")
    return {"path": env} if env else {}
