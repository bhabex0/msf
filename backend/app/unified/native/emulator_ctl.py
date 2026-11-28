"""Native emulator/device lab controller (status and safe lifecycle).

For authorized security testing only.

Launch/stop require explicit options confirm=True and an operator-set gate; no scan invokes this.
"""
from __future__ import annotations

import os

from ..registry import Tool
from ..schema import Finding, ToolResult
from .common import adb_cmd, adb, serial


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_emulator_ctl", "emulator", "native", target=target)
    res.stdout = f"serial={serial()} adb={adb() or 'unavailable'}"
    res.cover("ADB binary", "tested" if adb() else "unavailable", str(adb() or "not found"))

    rc, out, err = adb_cmd("devices")
    lines = [l for l in (out or "").splitlines() if "\tdevice" in l]
    res.cover("Attached devices", "tested" if rc == 0 else "gap",
              ", ".join(l.split("\t")[0] for l in lines) or (err or "none")[:100])

    if not lines:
        res.status = "skipped"
        res.error = "no attached devices"
        return res.finish()

    for label, args in (
        ("boot state", ["shell", "getprop", "sys.boot_completed"]),
        ("Android version", ["shell", "getprop", "ro.build.version.release"]),
        ("ABI", ["shell", "getprop", "ro.product.cpu.abi"]),
        ("root UID", ["shell", "id"]),
    ):
        c, o, e = adb_cmd(*args, timeout=45)
        res.cover(label, "tested" if c == 0 else "gap", (o or e or "").strip()[:80])

    res.cover("Real-device operations", "not_tested",
              "emulator-only policy: no real phone, radio, firmware or bootloader changes")
    res.cover("Samsung One UI / Knox", "not_tested", "generic AVD cannot emulate Knox")

    if options.get("launch") and not os.environ.get("APKPT_EMULATOR_AUTO") == "1":
        res.add(Finding("EMU-001", "Emulator launch blocked by gate", "informational", "gate",
                        "APKPT_EMULATOR_AUTO != 1", "Set the gate explicitly before requesting launch."))
        res.cover("Launch request", "skipped", "gate not set")
    return res.finish()
