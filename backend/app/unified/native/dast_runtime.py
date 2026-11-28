"""Native on-device runtime probe (read-only ADB checks).

For authorized security testing only.

Only non-invasive ADB queries are issued here. Gate manipulation belongs to the controlled
Frida wrappers, not to this module.
"""
from __future__ import annotations

import os
import re

from ..registry import Tool
from ..schema import Finding, ToolResult
from .common import adb_cmd, serial


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_dast_runtime", "dast", "native", target=target)
    pkg = target if target and "." in target and "/" not in target else _default_pkg()
    res.stdout = f"serial={serial()} package={pkg}"

    code, out, err = adb_cmd("shell", "getprop", "ro.build.version.release")
    res.cover("ADB connectivity", "tested" if code == 0 else "gap",
              (out or err).strip()[:120])
    if code != 0:
        res.status = "skipped"
        res.error = err or "adb unavailable"
        return res.finish()

    checks = [
        ("debuggable", ["shell", "dumpsys", "package", pkg], r"DEBUGGABLE", "medium"),
        ("root shell uid", ["shell", "id"], r"uid=0\(root\)", "low"),
        ("test-only instrumentation", ["shell", "pm", "list", "packages", "-3"], r"withsecure|frida", "medium"),
    ]
    for name, args, pattern, sev in checks:
        rc, o, e = adb_cmd(*args, timeout=45)
        matched = bool(re.search(pattern, o or "", re.I))
        res.cover(name, "tested" if rc == 0 else "gap",
                  ("matched" if matched else "not observed") if rc == 0 else (e or "error")[:100])
        if name == "debuggable" and matched:
            res.add(Finding("DAST-RT-001", "Package reported DEBUGGABLE at runtime", sev,
                            "runtime", "dumpsys package contained DEBUGGABLE",
                            "Ship a non-debuggable release build."))
    res.cover("Frida gate bypass", "not_tested",
              "controlled replay lives in the Frida wrapper; no forced values in this module")
    return res.finish()


def _default_pkg() -> str:
    return os.environ.get("APKPT_PACKAGE", "com.example.app")
